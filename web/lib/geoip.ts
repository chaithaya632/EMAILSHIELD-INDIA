/**
 * web/lib/geoip.ts
 * Server-side GeoIP resolution for EMAILSHIELD INDIA.
 *
 * Improvements:
 * - In-memory LRU cache (24h TTL, max 512 entries) + in-flight request deduplication.
 * - HTTPS primary provider (ipwho.is, 1000 req/day free over TLS) with ip-api.com fallback.
 * - Full IPv4 & IPv6 public address validation (blocks private, loopback, link-local, ULA, multicast).
 * - Guaranteed timer cleanup in try/finally blocks and null coordinates on failure.
 */

export interface GeoIPResult {
  ip: string;
  country: string;
  region: string;
  city: string;
  latitude: number | null;
  longitude: number | null;
  isp: string;
  org: string;
  asn: string;
  accuracy_radius_km: number | null;
  status: "Success" | "Private/Reserved IP" | "Unavailable";
  is_identified: boolean;
  flag: string;
  network_type: string;
  provider?: string;
}

const COUNTRY_FLAGS: Record<string, string> = {
  "United States": "🇺🇸", "India": "🇮🇳", "United Kingdom": "🇬🇧", "Germany": "🇩🇪",
  "France": "🇫🇷", "Russia": "🇷🇺", "Russian Federation": "🇷🇺", "China": "🇨🇳",
  "Japan": "🇯🇵", "Brazil": "🇧🇷", "Canada": "🇨🇦", "Australia": "🇦🇺",
  "Singapore": "🇸🇬", "Netherlands": "🇳🇱", "South Korea": "🇰🇷", "Italy": "🇮🇹",
  "Spain": "🇪🇸", "Mexico": "🇲🇽", "Indonesia": "🇮🇩", "Turkey": "🇹🇷",
  "Thailand": "🇹🇭", "Vietnam": "🇻🇳", "Pakistan": "🇵🇰", "Bangladesh": "🇧🇩",
  "Nigeria": "🇳🇬", "Egypt": "🇪🇬", "South Africa": "🇿🇦", "Ukraine": "🇺🇦",
  "Poland": "🇵🇱", "Romania": "🇷🇴", "Malaysia": "🇲🇾", "Philippines": "🇵🇭",
  "United Arab Emirates": "🇦🇪", "Saudi Arabia": "🇸🇦", "Israel": "🇮🇱",
  "Iran": "🇮🇷", "Ireland": "🇮🇪", "Sweden": "🇸🇪", "Switzerland": "🇨🇭",
  "Finland": "🇫🇮", "Norway": "🇳🇴", "Denmark": "🇩🇰", "Hong Kong": "🇭🇰",
  "Taiwan": "🇹🇼", "Argentina": "🇦🇷", "Chile": "🇨🇱", "Colombia": "🇨🇴",
};

const MAX_CACHE_ENTRIES = 512;
const CACHE_TTL_MS = 24 * 60 * 60 * 1000;
const geoCache = new Map<string, { result: GeoIPResult; expiresAt: number }>();
const inflightRequests = new Map<string, Promise<GeoIPResult>>();

function isPublicIPv4(ip: string): boolean {
  const parts = ip.split(".");
  if (parts.length !== 4) return false;
  if (parts.some((p) => !/^\d{1,3}$/.test(p))) return false;
  const nums = parts.map((p) => parseInt(p, 10));
  if (nums.some((n) => isNaN(n) || n < 0 || n > 255)) return false;

  if (nums[0] === 10) return false; // RFC 1918
  if (nums[0] === 172 && nums[1] >= 16 && nums[1] <= 31) return false; // RFC 1918
  if (nums[0] === 192 && nums[1] === 168) return false; // RFC 1918
  if (nums[0] === 127) return false; // Loopback
  if (nums[0] === 169 && nums[1] === 254) return false; // Link-local
  if (nums[0] >= 224) return false; // Multicast / reserved / broadcast
  if (nums[0] === 0) return false; // Current network
  if (nums[0] === 100 && nums[1] >= 64 && nums[1] <= 127) return false; // CGNAT
  if (nums[0] === 192 && nums[1] === 0 && nums[2] === 2) return false; // TEST-NET-1
  if (nums[0] === 198 && nums[1] === 51 && nums[2] === 100) return false; // TEST-NET-2
  if (nums[0] === 203 && nums[1] === 0 && nums[2] === 113) return false; // TEST-NET-3
  return true;
}

function isPublicIPv6(ip: string): boolean {
  const lower = ip.toLowerCase();
  if (!lower.includes(":") || !/^[0-9a-f:.]+$/i.test(lower)) return false;
  if (lower === "::1" || lower === "::") return false;
  if (lower.startsWith("::ffff:")) {
    return isPublicIPv4(lower.slice(7));
  }
  if (lower.startsWith("fc") || lower.startsWith("fd")) return false; // ULA fc00::/7
  if (/^fe[89ab][0-9a-f]:/i.test(lower)) return false; // Link-local fe80::/10
  if (lower.startsWith("ff")) return false; // Multicast ff00::/8
  if (lower.startsWith("2001:db8:") || lower.startsWith("2001:0db8:")) return false; // Documentation
  return true;
}

export function isPublicIP(ip: string): boolean {
  if (!ip || typeof ip !== "string") return false;
  const trimmed = ip.trim().replace(/^\[|\]$/g, "");
  if (!trimmed) return false;
  if (trimmed.includes(":")) return isPublicIPv6(trimmed);
  return isPublicIPv4(trimmed);
}

function privateIpResult(ip: string): GeoIPResult {
  return {
    ip,
    country: "Local / Private Network",
    region: "N/A",
    city: "N/A",
    latitude: null,
    longitude: null,
    isp: "Private Network",
    org: "Private Network",
    asn: "N/A",
    accuracy_radius_km: null,
    status: "Private/Reserved IP",
    is_identified: false,
    flag: "🌐",
    network_type: "Private / Internal",
  };
}

function unavailableResult(ip: string): GeoIPResult {
  return {
    ip,
    country: "Unknown",
    region: "Unknown",
    city: "Unknown",
    latitude: null,
    longitude: null,
    isp: "Unknown",
    org: "Unknown",
    asn: "Unknown",
    accuracy_radius_km: null,
    status: "Unavailable",
    is_identified: false,
    flag: "🌐",
    network_type: "Unknown",
  };
}

function classifyNetworkType(org: string, isp: string): string {
  const combined = `${org || ""} ${isp || ""}`.toLowerCase();
  if (
    /cloud|hosting|amazon|aws|google|microsoft|azure|digitalocean|linode|vultr|ovh|hetzner|cloudflare|oracle/.test(
      combined
    )
  ) {
    return "Cloud / Hosting";
  }
  return "Residential / Enterprise";
}

function setCacheEntry(ip: string, result: GeoIPResult) {
  if (geoCache.size >= MAX_CACHE_ENTRIES) {
    const oldestKey = geoCache.keys().next().value;
    if (oldestKey) geoCache.delete(oldestKey);
  }
  geoCache.set(ip, { result, expiresAt: Date.now() + CACHE_TTL_MS });
}

async function fetchFromIpWhoIs(ip: string): Promise<GeoIPResult | null> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 2500);
  try {
    const res = await fetch(`https://ipwho.is/${encodeURIComponent(ip)}`, {
      signal: controller.signal,
      headers: { Accept: "application/json" },
    });
    if (!res.ok) return null;
    const data = await res.json();
    if (!data || data.success !== true) return null;

    const country = data.country || "Unknown";
    const org = data.connection?.org || data.connection?.isp || "Unknown";
    const isp = data.connection?.isp || org;
    const asnRaw = data.connection?.asn;
    const asn = asnRaw ? `AS${asnRaw} (${org})` : "Unknown";

    return {
      ip: data.ip || ip,
      country,
      region: data.region || "Unknown",
      city: data.city || "Unknown",
      latitude: typeof data.latitude === "number" ? data.latitude : null,
      longitude: typeof data.longitude === "number" ? data.longitude : null,
      isp,
      org,
      asn,
      accuracy_radius_km: null,
      status: "Success",
      is_identified: true,
      flag: COUNTRY_FLAGS[country] || "🌐",
      network_type: classifyNetworkType(org, isp),
      provider: "ipwho.is (HTTPS)",
    };
  } catch {
    return null;
  } finally {
    clearTimeout(timeout);
  }
}

async function fetchFromIpApiFallback(ip: string): Promise<GeoIPResult | null> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 2000);
  try {
    const res = await fetch(
      `http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,message,country,regionName,city,lat,lon,isp,org,as,query`,
      {
        signal: controller.signal,
        headers: { Accept: "application/json" },
      }
    );
    if (!res.ok) return null;
    const data = await res.json();
    if (!data || data.status !== "success") return null;

    const country = data.country || "Unknown";
    const org = data.org || data.isp || "Unknown";
    const isp = data.isp || "Unknown";

    return {
      ip: data.query || ip,
      country,
      region: data.regionName || "Unknown",
      city: data.city || "Unknown",
      latitude: typeof data.lat === "number" ? data.lat : null,
      longitude: typeof data.lon === "number" ? data.lon : null,
      isp,
      org,
      asn: data.as || "Unknown",
      accuracy_radius_km: null,
      status: "Success",
      is_identified: true,
      flag: COUNTRY_FLAGS[country] || "🌐",
      network_type: classifyNetworkType(org, isp),
      provider: "ip-api.com (fallback)",
    };
  } catch {
    return null;
  } finally {
    clearTimeout(timeout);
  }
}

export async function resolveGeoIP(ip: string): Promise<GeoIPResult> {
  const trimmed = (ip || "").trim().replace(/^\[|\]$/g, "");
  if (!trimmed) return unavailableResult(trimmed);
  if (!isPublicIP(trimmed)) return privateIpResult(trimmed);

  // 1. Check LRU cache
  const cached = geoCache.get(trimmed);
  if (cached && cached.expiresAt > Date.now()) {
    return cached.result;
  }
  if (cached) geoCache.delete(trimmed);

  // 2. Deduplicate concurrent lookups for the same IP
  const existingPromise = inflightRequests.get(trimmed);
  if (existingPromise) return existingPromise;

  const lookupPromise = (async () => {
    try {
      const httpsResult = await fetchFromIpWhoIs(trimmed);
      if (httpsResult) {
        setCacheEntry(trimmed, httpsResult);
        return httpsResult;
      }

      const fallbackResult = await fetchFromIpApiFallback(trimmed);
      if (fallbackResult) {
        setCacheEntry(trimmed, fallbackResult);
        return fallbackResult;
      }

      return unavailableResult(trimmed);
    } finally {
      inflightRequests.delete(trimmed);
    }
  })();

  inflightRequests.set(trimmed, lookupPromise);
  return lookupPromise;
}

export async function resolveMultipleGeoIP(ips: string[]): Promise<GeoIPResult[]> {
  const uniqueIps = Array.from(new Set(ips.map((i) => (i || "").trim()).filter(Boolean)));
  const resolvedMap = new Map<string, GeoIPResult>();
  for (const ip of uniqueIps) {
    resolvedMap.set(ip, await resolveGeoIP(ip));
  }
  return ips.map((ip) => resolvedMap.get((ip || "").trim()) || unavailableResult(ip));
}
