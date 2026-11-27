import { NextRequest } from "next/server";
import { getAuthenticatedUser } from "@/lib/supabase/route";
import { apiSuccess, apiError } from "@/lib/api-response";
import { parseJsonBody } from "@/lib/case-helpers";

const VALID_STATUSES = ["Open", "In Progress", "Resolved", "Closed"] as const;

function buildScopedCaseQuery(client: any, userId: string, caseId: string) {
  const isUuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(caseId);
  const query = client.from("cases").select("*").eq("user_id", userId);
  return isUuid ? query.eq("id", caseId) : query.eq("case_number", caseId);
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
    const { data: caseRec, error: dbError } = await buildScopedCaseQuery(client, user.id, caseId).maybeSingle();

    if (dbError || !caseRec) {
      return apiError("NOT_FOUND", "Case not found or unauthorized.", 404);
    }

    return apiSuccess({
      case: {
        ...caseRec,
        case_id: caseRec.case_number || caseRec.id,
        verdict: caseRec.threat_verdict || caseRec.verdict || "CLEAN",
      },
    });
  } catch {
    return apiError("INTERNAL_ERROR", "Failed to retrieve case details.", 500);
  }
}

export async function PATCH(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  try {
    const { user, client, error } = await getAuthenticatedUser(request);

    if (error || !user) {
      return apiError("UNAUTHENTICATED", "Authentication required.", 401);
    }

    const parsed = await parseJsonBody(request);
    if (!parsed.ok) {
      return apiError("BAD_REQUEST", "Invalid JSON payload.", 400);
    }

    const { id: caseId } = await params;
    const updates: Record<string, any> = { updated_at: new Date().toISOString() };
    const { status, analyst_notes, assigned_investigator } = parsed.data;

    if (status !== undefined) {
      if (!VALID_STATUSES.includes(status)) {
        return apiError("VALIDATION_ERROR", `Status must be one of: ${VALID_STATUSES.join(", ")}.`, 400);
      }
      updates.status = status;
    }

    if (typeof analyst_notes === "string") {
      updates.analyst_notes = analyst_notes.slice(0, 5000);
    }

    if (typeof assigned_investigator === "string" && assigned_investigator.trim()) {
      updates.assigned_investigator = assigned_investigator.trim().slice(0, 120);
    }

    const isUuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(caseId);
    let updateQuery = client.from("cases").update(updates).eq("user_id", user.id);
    updateQuery = isUuid ? updateQuery.eq("id", caseId) : updateQuery.eq("case_number", caseId);

    const { data: updated, error: updErr } = await updateQuery.select("*").maybeSingle();

    if (updErr) {
      return apiError("INTERNAL_ERROR", "Failed to update investigation.", 500);
    }
    if (!updated) {
      return apiError("NOT_FOUND", "Case not found or unauthorized.", 404);
    }

    return apiSuccess({
      case: {
        ...updated,
        case_id: updated.case_number || updated.id,
        verdict: updated.threat_verdict || "CLEAN",
      },
    });
  } catch {
    return apiError("INTERNAL_ERROR", "Failed to update investigation.", 500);
  }
}

export async function DELETE(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  try {
    const { user, client, error } = await getAuthenticatedUser(request);

    if (error || !user) {
      return apiError("UNAUTHENTICATED", "Authentication required.", 401);
    }

    const { id: caseId } = await params;
    const isUuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(caseId);
    let delQuery = client.from("cases").delete().eq("user_id", user.id);
    delQuery = isUuid ? delQuery.eq("id", caseId) : delQuery.eq("case_number", caseId);

    const { error: delErr } = await delQuery;
    if (delErr) {
      return apiError("INTERNAL_ERROR", "Failed to delete investigation.", 500);
    }

    return apiSuccess({ deleted: true });
  } catch {
    return apiError("INTERNAL_ERROR", "Failed to delete investigation.", 500);
  }
}
