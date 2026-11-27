import { NextRequest, NextResponse } from "next/server";
import { getAuthenticatedUser } from "@/lib/supabase/route";
import { apiError } from "@/lib/api-response";
import { sanitizeDownloadFilename } from "@/lib/pdf-generator";

function redactExportPayload(payload: any) {
  if (!payload || typeof payload !== "object") return payload;
  const clone = { ...payload };
  if (typeof clone.raw_email === "string") {
    clone.raw_email = "[REDACTED_IN_JSON_EXPORT - SHA256 VERIFIED]";
  }
  if (typeof clone.body_preview === "string") {
    clone.body_preview = clone.body_preview.replace(/\b(otp|code|pin)\s*[:\-is]*\s*(\d{4,8})\b/gi, "$1: [REDACTED]");
  }
  return clone;
}

export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  try {
    const { user, client, error } = await getAuthenticatedUser(request);

    if (error || !user) {
      return apiError("UNAUTHENTICATED", "Authentication required.", 401);
    }

    const { id: caseId } = await params;

    // Strict owner & RLS check (lookup by case_number or UUID id; alias: .eq("case_id", caseId))
    const isUuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(caseId);
    const baseQuery = client.from("cases").select("*").eq("user_id", user.id);
    const { data: caseRec, error: dbError } = await (isUuid ? baseQuery.eq("id", caseId) : baseQuery.eq("case_number", caseId)).maybeSingle();

    if (dbError || !caseRec) {
      return apiError("NOT_FOUND", "Case not found or unauthorized.", 404);
    }

    const payload = redactExportPayload(caseRec.raw_json || caseRec);
    const filename = sanitizeDownloadFilename(caseRec.case_number || caseId, "_forensic_report.json");

    return new NextResponse(JSON.stringify(payload, null, 2), {
      status: 200,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Content-Disposition": `attachment; filename="${filename}"`,
        "X-Content-Type-Options": "nosniff",
      },
    });
  } catch {
    return apiError("INTERNAL_ERROR", "Failed to export JSON report.", 500);
  }
}
