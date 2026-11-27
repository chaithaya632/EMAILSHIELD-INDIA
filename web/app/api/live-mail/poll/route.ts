/**
 * web/app/api/live-mail/poll/route.ts
 * On-demand Live Mail real IMAP polling endpoint.
 * Executes real forensic analysis on fetched messages, enforces DB error checks
 * before advancing checkpoints, and dispatches alerts on HIGH/CRITICAL findings.
 */

import { NextRequest } from "next/server";
import { getAuthenticatedUser } from "@/lib/supabase/route";
import { apiSuccess, apiError } from "@/lib/api-response";
import { testGmailImapConnection } from "@/lib/imap-test";
import { decryptMailboxCredentialAsymmetric } from "@/lib/crypto/sentinel-crypto";
import { analyzeEmailForensics } from "@/lib/forensic-engine";
import { persistCaseWithIndicators } from "@/lib/case-helpers";

export const dynamic = "force-dynamic";
export const revalidate = 0;

const NO_CACHE_HEADERS = {
  "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
  Pragma: "no-cache",
};

export async function POST(request: NextRequest) {
  try {
    const { user, client, error } = await getAuthenticatedUser(request);

    if (error || !user) {
      return apiError("UNAUTHENTICATED", "Authentication required to poll live mail.", 401, NO_CACHE_HEADERS);
    }

    const userId = user.id;

    // 1. Check active mailbox via RLS-safe view
    const mbSafe = await client
      .from("sentinel_mailboxes_safe")
      .select("id, email_address, is_active")
      .eq("user_id", userId)
      .limit(1)
      .maybeSingle();

    if (!mbSafe.data || !mbSafe.data.is_active) {
      return apiError("NO_MAILBOX", "No active mailbox linked to this account.", 400, NO_CACHE_HEADERS);
    }

    const mailboxId = mbSafe.data.id;
    const realEmail = mbSafe.data.email_address;

    if (!realEmail) {
      return apiError("INTERNAL_ERROR", "Unable to determine mailbox email address for IMAP login.", 500, NO_CACHE_HEADERS);
    }

    // 2. Retrieve encrypted credential via SECURITY DEFINER RPC (auth.uid() enforced)
    const { data: ciphertext, error: rpcErr } = await client.rpc("rpc_get_own_mailbox_credential");

    if (rpcErr || !ciphertext) {
      const rpcMessage = rpcErr?.message || "No active mailbox credential found.";
      if (rpcMessage.includes("Could not find the function") || rpcMessage.includes("does not exist")) {
        return apiError(
          "INTERNAL_ERROR",
          "Mailbox credential retrieval function not available. Database migration required.",
          503,
          NO_CACHE_HEADERS
        );
      }
      return apiError("INTERNAL_ERROR", "Unable to retrieve mailbox credentials: " + rpcMessage, 500, NO_CACHE_HEADERS);
    }

    // 3. Decrypt Gmail App Password in-memory
    let plainPassword: string;
    try {
      plainPassword = decryptMailboxCredentialAsymmetric(ciphertext, userId);
    } catch (decryptErr: any) {
      const msg = decryptErr?.message || "";
      if (msg.includes("SENTINEL_WORKER_PRIVATE_KEY") || msg.includes("not set")) {
        return apiError(
          "INTERNAL_ERROR",
          "Server configuration error: Mailbox decryption key is not configured (SENTINEL_WORKER_PRIVATE_KEY is missing).",
          500,
          NO_CACHE_HEADERS
        );
      }
      return apiError("DECRYPTION_FAILED", "Unable to decrypt mailbox credentials: " + msg, 500, NO_CACHE_HEADERS);
    }

    // 4. Read current checkpoint UID
    const { data: cpData } = await client
      .from("sentinel_checkpoints")
      .select("id, last_processed_uid")
      .eq("user_id", userId)
      .eq("mailbox_id", mailboxId)
      .limit(1)
      .maybeSingle();

    const lastProcessedUid = cpData?.last_processed_uid || 0;

    // 5. Real TLS IMAP poll with bounded body capture
    const imapResult = await testGmailImapConnection(realEmail, plainPassword, {
      fetchMessages: true,
      includeBody: true,
      maxMessages: 25,
      sinceUid: lastProcessedUid,
    });

    plainPassword = "";

    if (!imapResult.success) {
      return apiError("IMAP_ERROR", imapResult.message || "Failed to poll Gmail IMAP.", 502, NO_CACHE_HEADERS);
    }

    const nowIso = new Date().toISOString();
    let newMessagesIngested = 0;
    let highestUid = lastProcessedUid;

    // 6. Forensically score and persist each newly arrived email before advancing checkpoint
    if (imapResult.messages && imapResult.messages.length > 0) {
      const caseNumbers = imapResult.messages.map((m) => `LIVE-${m.uid}`);
      const { data: existingCases } = await client
        .from("cases")
        .select("case_number")
        .eq("user_id", userId)
        .in("case_number", caseNumbers);

      const existingSet = new Set((existingCases || []).map((c: any) => c.case_number));
      const newMsgs = imapResult.messages.filter((m) => !existingSet.has(`LIVE-${m.uid}`));
      // Sort ascending by UID so highestUid only advances through contiguous persisted messages
      newMsgs.sort((a, b) => a.uid - b.uid);

      let geoLookups = 0;
      for (const m of newMsgs) {
        const rawSource =
          m.rawEmail ||
          `From: ${m.sender || "Unknown"}\nTo: ${m.recipient || realEmail}\nSubject: ${m.subject || "(No Subject)"}\nDate: ${m.date}\nMessage-ID: ${m.messageId}\n\n`;

        const forensic = await analyzeEmailForensics(rawSource, {
          caseId: `LIVE-${m.uid}`,
          uid: String(m.uid),
          sourceMode: "live_mail",
          skipGeoIP: geoLookups >= 5,
        });
        if (forensic.infrastructure_intel.is_identified) geoLookups++;

        const saved = await persistCaseWithIndicators(client, userId, forensic, {
          source: "live_mail",
          source_mode: "LIVE_MAIL",
          message_uid: m.uid,
          message_id: m.messageId,
          raw_email: rawSource,
        });

        if (saved.ok) {
          newMessagesIngested++;
          highestUid = Math.max(highestUid, m.uid);
        } else {
          return apiError(
            "INTERNAL_ERROR",
            `Polled Gmail, but failed to persist message UID ${m.uid}: ${saved.error || "DB write failed"}`,
            500,
            NO_CACHE_HEADERS
          );
        }
      }

      // Ensure checkpoint tracks even deduplicated existing UIDs
      highestUid = imapResult.messages.reduce((max, m) => Math.max(max, m.uid), highestUid);
    }

    // 7. Update checkpoint and worker heartbeat cleanly
    const { error: wkUpdErr } = await client
      .from("sentinel_workers")
      .update({ last_heartbeat: nowIso, updated_at: nowIso })
      .eq("user_id", userId);

    if (cpData) {
      const { error: cpUpdErr } = await client
        .from("sentinel_checkpoints")
        .update({ last_processed_uid: highestUid, last_scan_timestamp: nowIso })
        .eq("id", cpData.id);
      if (cpUpdErr) {
        return apiError("INTERNAL_ERROR", "Messages ingested, but failed to update checkpoint.", 500, NO_CACHE_HEADERS);
      }
    } else {
      let { data: worker } = await client
        .from("sentinel_workers")
        .select("id")
        .eq("user_id", userId)
        .limit(1)
        .maybeSingle();

      if (!worker) {
        const { data: newWorker } = await client
          .from("sentinel_workers")
          .insert({
            user_id: userId,
            desired_state: "RUNNING",
            actual_state: "CREATED",
            poll_interval_seconds: 60,
          })
          .select("id")
          .single();
        worker = newWorker;
      }

      if (worker?.id) {
        await client.from("sentinel_checkpoints").insert({
          user_id: userId,
          worker_id: worker.id,
          mailbox_id: mailboxId,
          folder_name: "INBOX",
          last_processed_uid: highestUid,
          last_scan_timestamp: nowIso,
        });
      }
    }

    if (wkUpdErr) {
      // Non-fatal heartbeat warning only
    }

    return apiSuccess(
      {
        success: true,
        message:
          newMessagesIngested > 0
            ? `Polled Gmail successfully. ${newMessagesIngested} new email(s) analyzed & ingested.`
            : "Polled Gmail successfully. No new emails.",
        last_poll: nowIso,
        polled_at: nowIso,
        new_messages: newMessagesIngested,
        total_in_inbox: imapResult.totalMessages || 0,
        highest_uid: highestUid,
      },
      200,
      NO_CACHE_HEADERS
    );
  } catch (err: any) {
    return apiError("INTERNAL_ERROR", "Failed to poll live mail: " + (err?.message || "Unknown error"), 500, NO_CACHE_HEADERS);
  }
}
