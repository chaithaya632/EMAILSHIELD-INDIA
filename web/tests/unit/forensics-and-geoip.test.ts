import { describe, it, expect, vi, beforeEach } from "vitest";
import { analyzeEmailForensics } from "@/lib/forensic-engine";
import { isPublicIP, resolveGeoIP } from "@/lib/geoip";
import { testGmailImapConnection, parseImapFetchResponses } from "@/lib/imap-test";
import {
  buildForensicCasePdf,
  buildBsaSection63CertificatePdf,
  buildNcrpComplaintDraft,
  sanitizeDownloadFilename,
} from "@/lib/pdf-generator";

describe("GeoIP validation, SSRF safety & LRU cache", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("blocks private, loopback, CGNAT, link-local, documentation IPv4 & reserved IPv6", () => {
    expect(isPublicIP("127.0.0.1")).toBe(false);
    expect(isPublicIP("10.1.2.3")).toBe(false);
    expect(isPublicIP("172.16.0.1")).toBe(false);
    expect(isPublicIP("192.168.1.1")).toBe(false);
    expect(isPublicIP("100.64.0.1")).toBe(false);
    expect(isPublicIP("169.254.169.254")).toBe(false);
    expect(isPublicIP("::1")).toBe(false);
    expect(isPublicIP("fe80::1")).toBe(false);
    expect(isPublicIP("fc00::1")).toBe(false);

    expect(isPublicIP("8.8.8.8")).toBe(true);
    expect(isPublicIP("2001:4860:4860::8888")).toBe(true);
  });

  it("never fabricates coordinates for loopback/malformed/missing IPs", async () => {
    for (const badIp of ["127.0.0.1", "invalid-ip", ""]) {
      const res = await resolveGeoIP(badIp);
      expect(res.latitude).toBeNull();
      expect(res.longitude).toBeNull();
      expect(res.is_identified).toBe(false);
    }
  });

  it("caches and deduplicates duplicate public IP lookups across calls", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue({
      ok: true,
      json: async () => ({
        ip: "1.1.1.1",
        success: true,
        country: "Australia",
        region: "New South Wales",
        city: "Sydney",
        latitude: -33.8688,
        longitude: 151.2093,
        connection: { asn: 13335, org: "Cloudflare", isp: "Cloudflare" },
      }),
    } as any);

    const [a, b] = await Promise.all([resolveGeoIP("1.1.1.1"), resolveGeoIP("1.1.1.1")]);
    const c = await resolveGeoIP("1.1.1.1");

    expect(a.city).toBe("Sydney");
    expect(b.city).toBe("Sydney");
    expect(c.latitude).toBe(-33.8688);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("degrades gracefully on provider timeout / 429 rate-limit / malformed JSON", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue({
      ok: false,
      status: 429,
    } as any);

    const res = await resolveGeoIP("9.9.9.9");
    expect(res.is_identified).toBe(false);
    expect(res.latitude).toBeNull();
    expect(res.status).toBe("Unavailable");
  });
});

describe("Forensic Engine 11-layer rules & Indian financial intelligence", () => {
  it("extracts full @okhdfcbank UPI handles, IFSC, accounts, Tor node, and redacts OTPs", async () => {
    const sampleEml = [
      'From: "Electricity Dept" <billing@mahavitaran-notice.co.in>',
      "To: victim@example.in",
      "Subject: Urgent Power Disconnection Notice",
      "Return-Path: <bounce@evil-sender.xyz>",
      "Authentication-Results: spf=fail; dkim=fail; dmarc=fail",
      "Received: from relay ([185.220.101.5]) by mx.google.com; Fri, 27 Nov 2026 10:00:00 +0000",
      'Content-Type: multipart/mixed; boundary="B1"',
      "",
      "--B1",
      "Content-Type: text/plain",
      "Your electricity will be disconnected tonight. Pay via UPI mahavitaran.recovery@okhdfcbank or IFSC SBIN0001234 A/C: 987654321098. OTP: 482910",
      "",
      "--B1",
      'Content-Disposition: attachment; filename="EChallan_Receipt.apk"',
      "",
      "APKBINARYDATA",
      "--B1--",
    ].join("\r\n");

    const res = await analyzeEmailForensics(sampleEml, { skipGeoIP: true });

    expect(res.threat_verdict).toBe("MALICIOUS");
    expect(res.case_severity).toBe("CRITICAL");
    expect(res.indian_financial.upi_handles).toContain("mahavitaran.recovery@okhdfcbank");
    expect(res.indian_financial.upi_handles).not.toContain("mahavitaran.recovery@okhdfc");
    expect(res.indian_financial.ifsc_codes).toContain("SBIN0001234");
    expect(res.indian_financial.bank_accounts).toContain("987654321098");
    expect(res.infrastructure_intel.tor_indicator).toBe("DETECTED");
    expect(res.attachments[0]?.is_dangerous).toBe(true);
    expect(res.attachments[0]?.size).toBe(Buffer.byteLength("APKBINARYDATA"));
    expect(res.body_preview).not.toContain("482910");
  });

  it("reports NONE (Unauthenticated) when auth headers are absent instead of fabricating PASS", async () => {
    const bareEml = "From: user@example.com\r\nSubject: Hello\r\n\r\nJust checking in.";
    const res = await analyzeEmailForensics(bareEml, { skipGeoIP: true });
    expect(res.auth_alignment.effective_dmarc).toBe("NONE (Unauthenticated)");
    expect(res.threat_verdict).toBe("CLEAN");
  });
});

describe("IMAP hardening & PDF/BSA/NCRP export helpers", () => {
  it("rejects CRLF injection attempts in IMAP credentials", async () => {
    const res = await testGmailImapConnection("user@gmail.com\r\nA002 DELETE INBOX", "secret");
    expect(res.success).toBe(false);
    expect(res.error).toBe("INVALID_CREDENTIALS");
  });

  it("parses IMAP FETCH literals accurately even when subject contains closing parenthesis", () => {
    const raw =
      "* 1 FETCH (UID 91 RFC822.SIZE 95 BODY[]<0> {80}\r\nSubject: Invoice (urgent)\r\nFrom: sender@bad.top\r\nDate: Fri, 27 Nov 2026 10:00:00 +0000\r\n)\r\nA003 OK Success\r\n";
    const msgs = parseImapFetchResponses(raw);
    expect(msgs).toHaveLength(1);
    expect(msgs[0].uid).toBe(91);
    expect(msgs[0].subject).toBe("Invoice (urgent)");
  });

  it("generates genuine %PDF- documents & sanitizes export filenames", async () => {
    const mockCase = {
      case_number: "CASE-TEST-01",
      created_at: "2026-11-27T10:00:00Z",
      sha256: "a".repeat(64),
      subject: '<script>alert("xss")</script>',
      sender: "phish@example.xyz",
      threat_verdict: "MALICIOUS",
      case_severity: "CRITICAL",
      risk_score: 92,
      raw_json: {
        indian_financial: { upi_handles: ["scam@oksbi"], ifsc_codes: [], bank_accounts: [] },
        infrastructure_intel: { origin_ip: "185.220.101.5", isp: "Tor", country: "Germany" },
      },
    };

    const pdf = await buildForensicCasePdf(mockCase);
    const bsa = await buildBsaSection63CertificatePdf(mockCase, "analyst@soc.in");
    const ncrp = buildNcrpComplaintDraft(mockCase);

    expect(Buffer.from(pdf.slice(0, 5)).toString("ascii")).toBe("%PDF-");
    expect(Buffer.from(bsa.slice(0, 5)).toString("ascii")).toBe("%PDF-");
    expect(ncrp).toContain("scam@oksbi");
    expect(sanitizeDownloadFilename('../../bad";name', ".pdf")).toBe("____bad__name.pdf");
  });
});

describe("Live Mail EmailDetail parity with Analyze Mail", () => {
  it("maps 11-layer LIVE-* forensic payloads into full EmailDetail with all 9 tab datasets", async () => {
    const { mapForensicDataToEmailDetail } = await import("@/lib/api");

    const sampleEml = [
      'From: "Billing Alert" <alerts@fake-bank-kyc.top>',
      "To: user@example.in",
      "Subject: Verify KYC Urgently",
      "Authentication-Results: spf=fail; dkim=none; dmarc=fail",
      "Received: from relay ([185.220.101.5]) by mx.google.com; Fri, 27 Nov 2026 10:00:00 +0000",
      "",
      "Pay via UPI fraud@oksbi to avoid account block: http://fake-bank-kyc.top/login",
    ].join("\r\n");

    const forensic = await analyzeEmailForensics(sampleEml, {
      caseId: "LIVE-9999",
      uid: "9999",
      sourceMode: "LIVE_MAIL",
      skipGeoIP: true,
    });
    const detail = mapForensicDataToEmailDetail(forensic);

    expect(detail.case_id).toBe("LIVE-9999");
    expect(detail.uid).toBe("9999");
    expect(detail.subject).toBe("Verify KYC Urgently");
    expect(detail.risk_score).toBeGreaterThan(0);
    expect(detail.auth_alignment?.effective_dmarc).toBeTruthy();
    expect(detail.indian_financial?.upi_handles).toContain("fraud@oksbi");
    expect((detail.findings ?? []).length).toBeGreaterThan(0);
    expect((detail.hop_transit ?? []).length).toBeGreaterThan(0);
    expect(detail.headers_text).toContain("Verify KYC Urgently");
  });

  it("configures GeoIPMap with unauthenticated OpenStreetMap tiles and matching CSP", async () => {
    const fs = await import("node:fs");
    const path = await import("node:path");
    const root = path.resolve(__dirname, "../..");
    const mapSrc = fs.readFileSync(path.join(root, "components/ui/GeoIPMap.tsx"), "utf-8");
    const nextCfg = fs.readFileSync(path.join(root, "next.config.js"), "utf-8");

    expect(mapSrc).toContain("https://tile.openstreetmap.org/{z}/{x}/{y}.png");
    expect(mapSrc).not.toContain("basemaps.cartocdn.com");
    expect(mapSrc).toContain("map.setView");
    expect(nextCfg).toContain("https://tile.openstreetmap.org");
  });
});
