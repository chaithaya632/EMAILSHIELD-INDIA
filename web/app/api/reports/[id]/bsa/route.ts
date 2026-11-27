import { NextRequest, NextResponse } from "next/server";
import { getAuthenticatedUser } from "@/lib/supabase/route";
import { apiError } from "@/lib/api-response";
import { buildBsaSection63CertificatePdf, sanitizeDownloadFilename } from "@/lib/pdf-generator";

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

    const pdfBytes = await buildBsaSection63CertificatePdf(caseRec, user.email || "SOC Analyst");
    const filename = sanitizeDownloadFilename(caseRec.case_number || caseId, "_BSA_Sec63_Certificate.pdf");

    return new NextResponse(Buffer.from(pdfBytes), {
      status: 200,
      headers: {
        "Content-Type": "application/pdf",
        "Content-Disposition": `attachment; filename="${filename}"`,
        "X-Content-Type-Options": "nosniff",
      },
    });
  } catch {
    return apiError("INTERNAL_ERROR", "Failed to generate BSA Section 63 certificate.", 500);
  }
}
