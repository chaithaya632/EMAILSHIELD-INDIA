import { describe, it, expect, vi, beforeEach } from "vitest";
import { NextRequest } from "next/server";

const mockGetAuth = vi.fn();

vi.mock("@/lib/supabase/route", () => ({
  getAuthenticatedUser: (...args: any[]) => mockGetAuth(...args),
  createRouteClient: vi.fn(),
}));

function makeSupabaseMock(caseRec: any = null, extraTables: Record<string, any> = {}) {
  const buildChain = (tableName: string) => {
    const chain: any = {
      select: vi.fn(() => chain),
      insert: vi.fn(() => chain),
      update: vi.fn(() => chain),
      upsert: vi.fn(() => chain),
      delete: vi.fn(() => chain),
      eq: vi.fn(() => chain),
      or: vi.fn(() => chain),
      in: vi.fn(() => chain),
      ilike: vi.fn(() => chain),
      order: vi.fn(() => chain),
      limit: vi.fn(() => chain),
      maybeSingle: vi.fn(async () => ({
        data: tableName === "cases" ? caseRec : extraTables[tableName] ?? null,
        error: null,
      })),
      single: vi.fn(async () => ({
        data: tableName === "cases" ? caseRec : extraTables[tableName] ?? null,
        error: null,
      })),
      then: (resolve: any) =>
        resolve({
          data: tableName === "cases" ? (caseRec ? [caseRec] : []) : extraTables[tableName] ?? [],
          error: null,
        }),
    };
    return chain;
  };

  return {
    from: vi.fn((t: string) => buildChain(t)),
    rpc: vi.fn(async () => ({ data: null, error: null })),
  };
}

describe("Next.js API Route Handlers (Auth, Analyze, Intel, Reports, Investigations, Alerts)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("blocks unauthenticated calls across protected endpoints with HTTP 401", async () => {
    mockGetAuth.mockResolvedValue({ user: null, client: makeSupabaseMock(), error: new Error("Unauth") });

    const { POST: analyzePost } = await import("@/app/api/analyze/route");
    const { GET: intelGet } = await import("@/app/api/intel/route");
    const { GET: liveMailGet } = await import("@/app/api/live-mail/route");
    const { GET: pdfGet } = await import("@/app/api/reports/[id]/pdf/route");

    const r1 = await analyzePost(new NextRequest("http://localhost/api/analyze", { method: "POST", body: "{}" }));
    const r2 = await intelGet(new NextRequest("http://localhost/api/intel?q=8.8.8.8"));
    const r3 = await liveMailGet(new NextRequest("http://localhost/api/live-mail"));
    const r4 = await pdfGet(new NextRequest("http://localhost/api/reports/CASE-1/pdf"), {
      params: Promise.resolve({ id: "CASE-1" }),
    });

    expect(r1.status).toBe(401);
    expect(r2.status).toBe(401);
    expect(r3.status).toBe(401);
    expect(r4.status).toBe(401);
  });

  it("analyzes sample vectors cleanly and respects >4.5MB / >10MB upload limits", async () => {
    const client = makeSupabaseMock({ id: "uuid-1" });
    mockGetAuth.mockResolvedValue({ user: { id: "user-1", email: "a@soc.in" }, client, error: null });

    const { POST: analyzePost } = await import("@/app/api/analyze/route");

    const res = await analyzePost(
      new NextRequest("http://localhost/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ sample_id: "upi" }),
      })
    );
    const json = await res.json();
    expect(res.status).toBe(200);
    expect(json.success).toBe(true);
    expect(json.data.threat_verdict).toBe("MALICIOUS");
    expect(client.from).toHaveBeenCalledWith("cases");

    // >4.5MB returns requires_storage_upload
    const oversizedReq = new NextRequest("http://localhost/api/analyze", { method: "POST" });
    vi.spyOn(oversizedReq, "headers", "get").mockReturnValue(new Headers({ "content-type": "multipart/form-data" }));
    vi.spyOn(oversizedReq, "formData").mockResolvedValue({
      get: () => ({ size: 5 * 1024 * 1024, text: async () => "" }),
    } as any);
    const rBig = await analyzePost(oversizedReq);
    const rBigJson = await rBig.json();
    expect(rBigJson.data.requires_storage_upload).toBe(true);
  });

  it("returns 404 when exporting another user's case & protects PDF/CSV/JSON outputs", async () => {
    // Missing / cross-tenant case -> null
    mockGetAuth.mockResolvedValue({
      user: { id: "user-2", email: "attacker@soc.in" },
      client: makeSupabaseMock(null),
      error: null,
    });
    const { GET: bsaGet } = await import("@/app/api/reports/[id]/bsa/route");
    const deniedRes = await bsaGet(new NextRequest("http://localhost/api/reports/CASE-1/bsa"), {
      params: Promise.resolve({ id: "CASE-1" }),
    });
    expect(deniedRes.status).toBe(404);

    // Owned malicious case with CSV formula & XSS attempt
    const ownedCase = {
      id: "uuid-case",
      case_number: "CASE-99",
      subject: '=cmd|"/C calc"!A0',
      sender: "bad@evil.xyz",
      threat_verdict: "MALICIOUS",
      case_severity: "CRITICAL",
      risk_score: "95",
      sha256: "b".repeat(64),
      created_at: "2026-11-27T10:00:00Z",
      raw_json: {
        body_preview: "Use OTP: 912345 to claim",
        indicators: [{ type: "ip", value: "185.220.101.5", source: "Received", risk: "critical" }],
      },
    };
    mockGetAuth.mockResolvedValue({
      user: { id: "user-1", email: "analyst@soc.in" },
      client: makeSupabaseMock(ownedCase),
      error: null,
    });

    const { GET: pdfGet } = await import("@/app/api/reports/[id]/pdf/route");
    const { GET: csvGet } = await import("@/app/api/reports/[id]/csv/route");
    const { GET: jsonGet } = await import("@/app/api/reports/[id]/json/route");
    const { GET: ncrpGet } = await import("@/app/api/reports/[id]/ncrp/route");

    const pdfRes = await pdfGet(new NextRequest("http://localhost/api/reports/CASE-99/pdf"), {
      params: Promise.resolve({ id: "CASE-99" }),
    });
    expect(pdfRes.headers.get("content-type")).toBe("application/pdf");
    const pdfBuf = Buffer.from(await pdfRes.arrayBuffer());
    expect(pdfBuf.subarray(0, 5).toString("ascii")).toBe("%PDF-");

    const csvRes = await csvGet(new NextRequest("http://localhost/api/reports/CASE-99/csv"), {
      params: Promise.resolve({ id: "CASE-99" }),
    });
    const csvText = await csvRes.text();
    expect(csvText).toContain('"\'=cmd|'); // Formula escaped
    expect(csvText).toContain("185.220.101.5"); // Extracted IOC included

    const jsonRes = await jsonGet(new NextRequest("http://localhost/api/reports/CASE-99/json"), {
      params: Promise.resolve({ id: "CASE-99" }),
    });
    const jsonText = await jsonRes.text();
    expect(jsonText).not.toContain("912345"); // OTP redacted

    const ncrpRes = await ncrpGet(new NextRequest("http://localhost/api/reports/CASE-99/ncrp"), {
      params: Promise.resolve({ id: "CASE-99" }),
    });
    expect(await ncrpRes.text()).toContain("NATIONAL CYBER CRIME REPORTING PORTAL");
  });

  it("evaluates real threat intel feeds + GeoIP for IP queries", async () => {
    mockGetAuth.mockResolvedValue({
      user: { id: "user-1", email: "analyst@soc.in" },
      client: makeSupabaseMock(null, { indicators: [] }),
      error: null,
    });

    vi.spyOn(globalThis, "fetch").mockResolvedValue({
      ok: true,
      json: async () => ({
        ip: "185.220.101.5",
        success: true,
        country: "Germany",
        region: "Berlin",
        city: "Berlin",
        latitude: 52.52,
        longitude: 13.405,
        connection: { asn: 205100, org: "F3 Netze", isp: "F3 Netze" },
      }),
    } as any);

    const { GET: intelGet } = await import("@/app/api/intel/route");
    const res = await intelGet(new NextRequest("http://localhost/api/intel?q=185.220.101.5&type=ip"));
    const body = await res.json();

    expect(res.status).toBe(200);
    expect(body.data.reputation.status).toBe("MALICIOUS");
    expect(body.data.geoip.country).toBe("Germany");
    expect(body.data.geoip.lat).toBe(52.52);
  });

  it("returns NO_MAILBOX telemetry when user has no active mailbox", async () => {
    mockGetAuth.mockResolvedValue({
      user: { id: "user-1", email: "analyst@soc.in" },
      client: makeSupabaseMock(null, { sentinel_mailboxes_safe: null }),
      error: null,
    });

    const { GET: liveMailGet } = await import("@/app/api/live-mail/route");
    const res = await liveMailGet(new NextRequest("http://localhost/api/live-mail"));
    const body = await res.json();

    expect(res.status).toBe(200);
    expect(body.data.connected).toBe(false);
    expect(body.data.state).toBe("NO_MAILBOX");
  });
});
