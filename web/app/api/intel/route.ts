import { NextRequest } from "next/server";
import dns from "node:dns/promises";
import { getAuthenticatedUser } from "@/lib/supabase/route";
import { apiSuccess, apiError } from "@/lib/api-response";
import { resolveGeoIP, isPublicIP } from "@/lib/geoip";
import { evaluateInfrastructureSignals, matchThreatFeed } from "@/lib/threat-intel-data";

const VALID_DOMAIN_RE = /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}$/;

async function fetchLiveRdap(domain: string) {
  if (!VALID_DOMAIN_RE.test(domain)) return null;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 2500);
  try {
    const res = await fetch(`https://rdap.org/domain/${encodeURIComponent(domain)}`, {
      signal: controller.signal,
      headers: { Accept: "application/rdap+json, application/json" },
    });
    if (!res.ok) return null;
    const rdap = await res.json();

    let registrar = "Unknown / Redacted";
    if (Array.isArray(rdap.entities)) {
      for (const ent of rdap.entities) {
        if (Array.isArray(ent.roles) && ent.roles.includes("registrar") && Array.isArray(ent.vcardArray?.[1])) {
          const fnEntry = ent.vcardArray[1].find((item: any) => item[0] === "fn");
          if (fnEntry?.[3]) {
            registrar = String(fnEntry[3]);
            break;
          }
        }
      }
    }

    let created = "Unavailable";
    let expires = "Unavailable";
    if (Array.isArray(rdap.events)) {
      for (const ev of rdap.events) {
        if (ev.eventAction === "registration" && ev.eventDate) created = ev.eventDate;
        if (ev.eventAction === "expiration" && ev.eventDate) expires = ev.eventDate;
      }
    }

    return {
      registrar,
      created,
      expires,
      status: Array.isArray(rdap.status) ? rdap.status.slice(0, 6) : [],
    };
  } catch {
    return null;
  } finally {
    clearTimeout(timeout);
  }
}

async function resolveDomainDns(domain: string) {
  if (!VALID_DOMAIN_RE.test(domain)) {
    return { dns: [], aIps: [] as string[], authentication: undefined };
  }

  const dnsRecords: Array<{ type: string; value: string }> = [];
  let aIps: string[] = [];
  let spf = "NOT FOUND";
  let dmarc = "NOT FOUND";

  const [aRes, mxRes, txtRes, dmarcRes] = await Promise.allSettled([
    dns.resolve4(domain),
    dns.resolveMx(domain),
    dns.resolveTxt(domain),
    dns.resolveTxt(`_dmarc.${domain}`),
  ]);

  if (aRes.status === "fulfilled") {
    aIps = aRes.value.slice(0, 4);
    for (const ip of aIps) dnsRecords.push({ type: "A", value: ip });
  }
  if (mxRes.status === "fulfilled") {
    for (const mx of mxRes.value.slice(0, 4)) {
      dnsRecords.push({ type: "MX", value: `${mx.priority} ${mx.exchange}` });
    }
  }
  if (txtRes.status === "fulfilled") {
    for (const chunks of txtRes.value) {
      const txt = chunks.join("");
      if (txt.toLowerCase().startsWith("v=spf1")) {
        spf = txt.slice(0, 120);
        dnsRecords.push({ type: "TXT (SPF)", value: txt });
      }
    }
  }
  if (dmarcRes.status === "fulfilled") {
    for (const chunks of dmarcRes.value) {
      const txt = chunks.join("");
      if (txt.toLowerCase().startsWith("v=dmarc1")) {
        dmarc = txt.slice(0, 120);
        dnsRecords.push({ type: "TXT (DMARC)", value: txt });
      }
    }
  }

  return {
    dns: dnsRecords,
    aIps,
    authentication: {
      spf,
      dkim: "DomainKey Selector Dependent (Per-Email)",
      dmarc,
    },
  };
}

export async function GET(request: NextRequest) {
  try {
    const { user, client, error } = await getAuthenticatedUser(request);

    if (error || !user) {
      return apiError("UNAUTHENTICATED", "Authentication required to query threat intelligence.", 401);
    }

    const { searchParams } = new URL(request.url);
    const rawQuery =
      searchParams.get("query")?.trim() ||
      searchParams.get("indicator")?.trim() ||
      searchParams.get("q")?.trim();
    const explicitType = searchParams.get("type")?.trim().toLowerCase();

    if (!rawQuery) {
      return apiError("BAD_REQUEST", "Indicator query parameter is required.", 400);
    }

    let query = rawQuery.replace(/^hxxps:\/\//i, "https://").replace(/^hxxp:\/\//i, "http://").replace(/\[\.\]/g, ".");

    const isIpv4 = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/.test(query);
    const isIpv6 = !isIpv4 && query.includes(":") && /^[0-9a-f:.]+$/i.test(query);
    const isIp = isIpv4 || isIpv6;
    const isUrl = /^https?:\/\//i.test(query);
    const isEmail = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(query);
    const isHash = /^[a-fA-F0-9]{64}$/.test(query);
    const isDomain = !isIp && !isUrl && !isEmail && !isHash && VALID_DOMAIN_RE.test(query);

    const detectedType =
      explicitType && ["ip", "domain", "url", "hash", "email"].includes(explicitType)
        ? explicitType.toUpperCase()
        : isIp
        ? "IP"
        : isUrl
        ? "URL"
        : isEmail
        ? "EMAIL"
        : isDomain
        ? "DOMAIN"
        : isHash
        ? "SHA256"
        : "UNKNOWN";

    // Extract domain for DNS/RDAP when querying domain, URL, or email
    let targetDomain = "";
    if (isDomain) targetDomain = query.toLowerCase();
    else if (isUrl) {
      try {
        targetDomain = new URL(query).hostname.toLowerCase();
      } catch {
        targetDomain = "";
      }
    } else if (isEmail) {
      targetDomain = query.split("@")[1]?.toLowerCase() || "";
    }

    // 1. Check historical matches inside caller's RLS indicators table
    const { data: priorIndicators } = await client
      .from("indicators")
      .select("case_id, type, value, source, created_at")
      .eq("user_id", user.id)
      .ilike("value", query)
      .limit(10);

    // 2. Match local threat feeds + DNS/RDAP + GeoIP
    const localFeedHit = matchThreatFeed(query) || (targetDomain ? matchThreatFeed(targetDomain) : null);

    let geoip: any = null;
    let rdap: any = null;
    let dnsRecords: Array<{ type: string; value: string }> | undefined;
    let authentication: any;
    const reasons: string[] = [];
    let score = 0;

    if (localFeedHit) {
      score = Math.max(score, localFeedHit.confidence);
      reasons.push(`Threat Feed Match (${localFeedHit.feed}): ${localFeedHit.evidence}`);
    }

    if (priorIndicators && priorIndicators.length > 0) {
      score = Math.max(score, 45);
      reasons.push(`Observed in ${priorIndicators.length} prior investigation record(s) in your SOC workspace.`);
    }

    if (targetDomain) {
      const [dnsRes, rdapRes] = await Promise.all([resolveDomainDns(targetDomain), fetchLiveRdap(targetDomain)]);
      dnsRecords = dnsRes.dns;
      authentication = dnsRes.authentication;
      rdap = rdapRes;

      if (/\.(xyz|top|site|tk|ml|gq|icu|cfd)$/i.test(targetDomain)) {
        score = Math.max(score, 55);
        reasons.push(`High-risk disposable TLD observed (${targetDomain}).`);
      }

      if (dnsRes.authentication?.dmarc === "NOT FOUND") {
        score = Math.max(score, 25);
        reasons.push("No DMARC TXT policy found for domain.");
      }

      // If no direct IP query, resolve first public A record for infrastructure telemetry
      const firstPublicIp = dnsRes.aIps.find((ip) => isPublicIP(ip));
      if (firstPublicIp) {
        const geo = await resolveGeoIP(firstPublicIp);
        const infra = evaluateInfrastructureSignals({
          ip: firstPublicIp,
          asn: geo.asn,
          org: geo.org,
          isp: geo.isp,
        });
        if (infra.isTor || infra.threatHit) {
          score = Math.max(score, 90);
          reasons.push(`Resolved host IP ${firstPublicIp} flagged (${infra.isTor ? "Tor Exit Node" : infra.threatHit?.category}).`);
        }
        geoip = {
          country: geo.country,
          city: geo.city,
          region: geo.region,
          lat: geo.latitude,
          lon: geo.longitude,
          isp: geo.isp,
          asn: geo.asn,
          accuracy_radius_km: geo.accuracy_radius_km,
          is_identified: geo.is_identified,
          flag: geo.flag,
        };
      }
    }

    if (isIp) {
      const geo = await resolveGeoIP(query);
      const infra = evaluateInfrastructureSignals({
        ip: query,
        asn: geo.asn,
        org: geo.org,
        isp: geo.isp,
      });

      if (infra.isTor) {
        score = Math.max(score, 85);
        reasons.push("IP matches verified Tor Project Exit Node list.");
      }
      if (infra.isVpn) {
        score = Math.max(score, 45);
        reasons.push(`Commercial VPN / anonymization infrastructure detected (${infra.vpnProvider}).`);
      }
      if (infra.isBotnet) {
        score = Math.max(score, 80);
        reasons.push("ASN associated with residential spambot / botnet pool.");
      }
      if (!isPublicIP(query)) {
        reasons.push("Private, loopback, or reserved IPv4/IPv6 range — no public routing.");
      }

      geoip = {
        country: geo.country,
        city: geo.city,
        region: geo.region,
        lat: geo.latitude,
        lon: geo.longitude,
        isp: geo.isp,
        asn: geo.asn,
        accuracy_radius_km: geo.accuracy_radius_km,
        is_identified: geo.is_identified,
        flag: geo.flag,
      };
    }

    if (reasons.length === 0) {
      reasons.push("No active blacklist matches found across configured local threat feeds or prior SOC cases.");
    }

    const status = score >= 75 ? "MALICIOUS" : score >= 40 ? "SUSPICIOUS" : "CLEAN";

    return apiSuccess({
      query,
      type: detectedType,
      reputation: {
        score,
        status,
        reasons,
      },
      geoip,
      rdap,
      dns: dnsRecords,
      authentication,
      case_matches: (priorIndicators || []).length,
    });
  } catch {
    return apiError("INTERNAL_ERROR", "Failed to query threat intelligence.", 500);
  }
}
