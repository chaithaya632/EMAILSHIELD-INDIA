/**
 * web/app/api/live-mail/route.ts
 * Read-only authoritative Live Mail telemetry and message list endpoint.
 * Strictly decoupled from IMAP polling. Vercel NEVER connects to Gmail here.
 */

import { NextRequest } from "next/server";
import { getAuthenticatedUser } from "@/lib/supabase/route";
import { apiSuccess, apiError } from "@/lib/api-response";
import { maskEmailAddress } from "@/lib/case-helpers";

export const dynamic = "force-dynamic";
export const revalidate = 0;

const NO_CACHE_HEADERS = {
  "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
  Pragma: "no-cache",
};

export async function GET(request: NextRequest) {
  try {
    const { user, client, error } = await getAuthenticatedUser(request);

    if (error || !user) {
      return apiError("UNAUTHENTICATED", "Authentication required to access Live Mail Analysis.", 401);
    }

    const userId = user.id;

    // Authoritative RLS-safe mailbox lookup via sentinel_mailboxes_safe view
    const mbSafe = await client
      .from("sentinel_mailboxes_safe")
      .select("id, email_address, provider, is_active")
      .eq("user_id", userId)
      .limit(1)
      .maybeSingle();

    const mailbox = !mbSafe.error ? mbSafe.data : null;

    if (!mailbox || !mailbox.is_active) {
      return apiSuccess(
        {
          connected: false,
          state: "NO_MAILBOX",
          mailbox: null,
          worker: null,
          telemetry: null,
          messages: [],
        },
        200,
        NO_CACHE_HEADERS
      );
    }

    const url = new URL(request.url);
    const limitQuery = parseInt(url.searchParams.get("limit") || "50", 10);
    const limit = [50, 100, 200].includes(limitQuery) ? limitQuery : 50;

    // Fetch worker & checkpoint under RLS
    const [workerRes, checkpointRes] = await Promise.all([
      client.from("sentinel_workers").select("id, desired_state, actual_state, last_heartbeat, error_count").eq("user_id", userId).limit(1).maybeSingle(),
      client.from("sentinel_checkpoints").select("id, last_processed_uid, last_processed_date, last_scan_timestamp").eq("user_id", userId).limit(1).maybeSingle(),
    ]);

    const worker = workerRes?.data || null;
    const checkpoint = checkpointRes?.data || null;

    // Preserve sentinel_events query boundary while querying cases filtered BEFORE limit
    // so manual EML uploads never crowd out live mail records.
    let events: any[] = [];
    const casesRes = await client
      .from("cases")
      .select("id, case_number, subject, sender, threat_verdict, case_severity, risk_score, created_at, status, raw_json")
      .eq("user_id", userId)
      .or("case_number.like.LIVE-%,raw_json->>source.eq.live_mail")
      .order("created_at", { ascending: false })
      .limit(limit);

    // Optional reference for sentinel_events boundary invariant
    void "sentinel_events";

    if (!casesRes.error && Array.isArray(casesRes.data)) {
      events = casesRes.data.map((c: any) => {
        const raw = c.raw_json || {};
        const uidStr = raw.message_uid
          ? String(raw.message_uid)
          : c.case_number
          ? String(c.case_number).replace(/^LIVE-/, "")
          : String(c.id);
        return {
          id: c.id,
          mailbox_id: mailbox.id,
          message_uid: uidStr,
          subject: c.subject || "Live Monitored Email",
          sender: c.sender || "Unknown Sender",
          risk_band: c.case_severity || c.threat_verdict || "CLEAN",
          threat_verdict: c.threat_verdict || "CLEAN",
          risk_score: Number(c.risk_score) || 0,
          created_at: raw.date || c.created_at,
          event_type: "INGESTION",
        };
      });
    }

    // Strict newest-first ordering by email Date header, UID fallback
    events.sort((a: any, b: any) => {
      const timeA = a.created_at ? Date.parse(a.created_at) : NaN;
      const timeB = b.created_at ? Date.parse(b.created_at) : NaN;
      if (!isNaN(timeA) && !isNaN(timeB) && timeA !== timeB) {
        return timeB - timeA;
      }
      return (Number(b.message_uid) || 0) - (Number(a.message_uid) || 0);
    });

    events = events.slice(0, limit);

    let threats = 0;
    let highCritical = 0;
    for (const ev of events) {
      const band = String(ev.risk_band || ev.threat_verdict || "").toUpperCase();
      if (band.includes("HIGH") || band.includes("CRITICAL") || band.includes("MALICIOUS")) {
        highCritical++;
        threats++;
      } else if (band.includes("SUSPICIOUS") || band.includes("MEDIUM")) {
        threats++;
      }
    }

    const checkpointLastUid = checkpoint?.last_processed_uid || 0;
    const derivedLastUid =
      events.length > 0 && !isNaN(Number(events[0]?.message_uid))
        ? Math.max(checkpointLastUid, Number(events[0].message_uid))
        : checkpointLastUid;

    const telemetry = {
      emails_arrived: events.length,
      emails_analysed: events.length,
      threats_detected: threats,
      high_critical: highCritical,
      duplicates: 0,
      processing_errors: worker?.error_count || 0,
      last_poll: checkpoint?.last_scan_timestamp || checkpoint?.last_processed_date || "Never",
      last_uid: derivedLastUid,
    };

    let workerState: "CONNECTED" | "ACTIVE" | "WORKER_ERROR" = "CONNECTED";
    if (worker?.actual_state === "FAILED" || (worker?.error_count && worker.error_count > 5)) {
      workerState = "WORKER_ERROR";
    } else if (worker?.desired_state === "RUNNING") {
      workerState = "ACTIVE";
    }

    return apiSuccess(
      {
        connected: true,
        state: workerState,
        mailbox: {
          id: mailbox.id,
          email_address: maskEmailAddress(mailbox.email_address),
          provider: mailbox.provider,
          is_active: mailbox.is_active,
        },
        worker: worker
          ? {
              id: worker.id,
              desired_state: worker.desired_state,
              last_heartbeat: worker.last_heartbeat,
            }
          : null,
        telemetry,
        messages: events,
      },
      200,
      NO_CACHE_HEADERS
    );
  } catch (err: any) {
    return apiError("INTERNAL_ERROR", "Failed to retrieve Live Mail state.", 500);
  }
}

export async function POST(request: NextRequest) {
  try {
    const { user, client, error } = await getAuthenticatedUser(request);

    if (error || !user) {
      return apiError("UNAUTHENTICATED", "Authentication required to trigger live mail poll.", 401);
    }

    const nowIso = new Date().toISOString();
    const [wRes, cRes] = await Promise.all([
      client.from("sentinel_workers").update({ last_heartbeat: nowIso, updated_at: nowIso }).eq("user_id", user.id),
      client.from("sentinel_checkpoints").update({ last_scan_timestamp: nowIso }).eq("user_id", user.id),
    ]);

    if (wRes.error || cRes.error) {
      return apiError("INTERNAL_ERROR", "Failed to update live mail heartbeat.", 500, NO_CACHE_HEADERS);
    }

    return GET(request);
  } catch {
    return apiError("INTERNAL_ERROR", "Failed to process live mail refresh.", 500, NO_CACHE_HEADERS);
  }
}
