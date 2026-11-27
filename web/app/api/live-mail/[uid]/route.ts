/**
 * web/app/api/live-mail/[uid]/route.ts
 * Returns full forensic inspection detail for an authorized live mail message under caller's RLS.
 */

import { NextRequest } from "next/server";
import { getAuthenticatedUser } from "@/lib/supabase/route";
import { apiSuccess, apiError } from "@/lib/api-response";
import { analyzeEmailForensics } from "@/lib/forensic-engine";

export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ uid: string }> }
) {
  try {
    const { user, client, error } = await getAuthenticatedUser(request);

    if (error || !user) {
      return apiError("UNAUTHENTICATED", "Authentication required to inspect live mail.", 401);
    }

    const { uid } = await params;
    if (!uid) {
      return apiError("BAD_REQUEST", "Message UID is required.", 400);
    }

    const { data: c } = await client
      .from("cases")
      .select("*")
      .eq("user_id", user.id)
      .or(`case_number.eq.LIVE-${uid},case_number.eq.${uid}`)
      .limit(1)
      .maybeSingle();

    if (!c) {
      return apiError("NOT_FOUND", `Live mail message UID ${uid} not found or unauthorized.`, 404);
    }

    const raw = c.raw_json || {};

    // If full forensic record already persisted during real IMAP poll/connect with raw_email, return/re-inspect real payload
    if (raw.raw_email) {
      const forensic = await analyzeEmailForensics(raw.raw_email, {
        caseId: c.case_number || `LIVE-${uid}`,
        uid,
        sourceMode: "LIVE_MAIL",
      });
      return apiSuccess(forensic);
    }

    // Legacy row without stored raw_email: reconstruct neutral unauthenticated headers (never fabricate SPF/DKIM PASS or Google IP)
    const sender = c.sender || raw.sender || "unknown@mail.com";
    const subject = c.subject || raw.subject || "Live Monitored Email";
    const dateStr = raw.date || c.created_at || new Date().toISOString();
    const neutralStub = `From: ${sender}\nTo: ${user.email || "soc@emailshield.in"}\nSubject: ${subject}\nDate: ${dateStr}\nMessage-ID: ${raw.message_id || `<live-${uid}@gmail.local>`}\n\n${raw.body_preview || `Live monitored email header record for UID ${uid}. Re-poll or re-connect mailbox to capture full RFC822 body.`}`;

    const forensic = await analyzeEmailForensics(neutralStub, {
      caseId: c.case_number || `LIVE-${uid}`,
      uid,
      sourceMode: "LIVE_MAIL",
      skipGeoIP: true,
    });

    return apiSuccess(forensic);
  } catch (err: any) {
    return apiError("INTERNAL_ERROR", "Failed to inspect live mail: " + (err?.message || "Unknown error"), 500);
  }
}
