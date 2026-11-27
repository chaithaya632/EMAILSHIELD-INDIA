import { NextRequest } from "next/server";
import { getAuthenticatedUser } from "@/lib/supabase/route";
import { apiSuccess, apiError } from "@/lib/api-response";

export async function GET(request: NextRequest) {
  try {
    const { user, client, error } = await getAuthenticatedUser(request);

    if (error || !user) {
      return apiError("UNAUTHENTICATED", "Authentication required to view investigations.", 401);
    }

    const { searchParams } = new URL(request.url);
    const severity = searchParams.get("severity")?.trim();
    const search = searchParams.get("search")?.trim();

    let query = client
      .from("cases")
      .select("id, case_number, subject, sender, threat_verdict, case_severity, risk_score, created_at, status, assigned_investigator")
      .eq("user_id", user.id)
      .order("created_at", { ascending: false })
      .limit(100);

    if (severity && severity.toUpperCase() !== "ALL") {
      const upperSev = severity.toUpperCase();
      if (["LOW", "MEDIUM", "HIGH", "CRITICAL"].includes(upperSev)) {
        query = query.eq("case_severity", upperSev);
      } else {
        query = query.ilike("threat_verdict", `%${severity}%`);
      }
    }

    if (search) {
      // Strip PostgREST reserved filter characters (commas/parentheses) to prevent filter syntax injection
      const safeTerm = search.replace(/[(),]/g, " ").trim();
      if (safeTerm) {
        query = query.or(`subject.ilike.%${safeTerm}%,sender.ilike.%${safeTerm}%,case_number.ilike.%${safeTerm}%`);
      }
    }

    const { data: cases, error: dbError } = await query;

    if (dbError) {
      return apiError("INTERNAL_ERROR", "Failed to retrieve investigations.", 500);
    }

    return apiSuccess({
      cases: (cases || []).map((c: any) => ({
        ...c,
        case_id: c.case_number || c.id,
        verdict: c.threat_verdict || "CLEAN",
        severity: c.case_severity || "LOW",
      })),
    });
  } catch {
    return apiError("INTERNAL_ERROR", "Failed to list cases.", 500);
  }
}
