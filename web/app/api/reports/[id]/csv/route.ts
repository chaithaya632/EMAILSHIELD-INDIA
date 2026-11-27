import { NextRequest, NextResponse } from "next/server";
import { getAuthenticatedUser } from "@/lib/supabase/route";
import { apiError } from "@/lib/api-response";
import { sanitizeDownloadFilename } from "@/lib/pdf-generator";

function escapeCsvCell(val: unknown): string {
  let str = String(val ?? "");
  // Prevent CSV spreadsheet formula injection (=, +, -, @, tab, CR)
  if (/^[=+\-@\t\r]/.test(str)) {
    str = "'" + str;
  }
  return `"${str.replace(/"/g, '""')}"`;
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

    const cNum = caseRec.case_number || caseRec.id;
    const raw = caseRec.raw_json || {};
    const headers = "Case_ID,Indicator_Type,Value,Source,Risk_Level,Verdict,Risk_Score,SHA256,Created_At\n";
    const rows: string[] = [];

    // Summary row
    rows.push(
      [
        escapeCsvCell(cNum),
        escapeCsvCell("CASE_SUMMARY"),
        escapeCsvCell(caseRec.subject || "No Subject"),
        escapeCsvCell(caseRec.sender || "Unknown"),
        escapeCsvCell(caseRec.case_severity || "LOW"),
        escapeCsvCell(caseRec.threat_verdict || "CLEAN"),
        escapeCsvCell(caseRec.risk_score),
        escapeCsvCell(caseRec.sha256),
        escapeCsvCell(caseRec.created_at),
      ].join(",")
    );

    // Extracted IOC rows
    const indicators = Array.isArray(raw.indicators) ? raw.indicators : [];
    for (const ind of indicators) {
      rows.push(
        [
          escapeCsvCell(cNum),
          escapeCsvCell(String(ind.type || "IOC").toUpperCase()),
          escapeCsvCell(ind.defanged || ind.value),
          escapeCsvCell(ind.source || "Forensic Engine"),
          escapeCsvCell(String(ind.risk || "unknown").toUpperCase()),
          escapeCsvCell(caseRec.threat_verdict || "CLEAN"),
          escapeCsvCell(caseRec.risk_score),
          escapeCsvCell(caseRec.sha256),
          escapeCsvCell(caseRec.created_at),
        ].join(",")
      );
    }

    const csvContent = headers + rows.join("\n");
    const filename = sanitizeDownloadFilename(cNum, "_indicators.csv");

    return new NextResponse(csvContent, {
      status: 200,
      headers: {
        "Content-Type": "text/csv; charset=utf-8",
        "Content-Disposition": `attachment; filename="${filename}"`,
        "X-Content-Type-Options": "nosniff",
      },
    });
  } catch {
    return apiError("INTERNAL_ERROR", "Failed to export CSV report.", 500);
  }
}
