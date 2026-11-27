/**
 * web/app/api/live-mail/mailbox/connect/route.ts
 * Secure mailbox connection & asymmetric credential provisioning endpoint.
 * Performs initial IMAP fetch + real forensic analysis on fetched messages.
 */

import { NextRequest } from "next/server";
import { getAuthenticatedUser } from "@/lib/supabase/route";
import { apiSuccess, apiError } from "@/lib/api-response";
import { testGmailImapConnection } from "@/lib/imap-test";
import { encryptMailboxCredentialAsymmetric } from "@/lib/crypto/sentinel-crypto";
import { analyzeEmailForensics } from "@/lib/forensic-engine";
import { maskEmailAddress, persistCaseWithIndicators } from "@/lib/case-helpers";

export async function POST(request: NextRequest) {
  try {
    const { user, client, error } = await getAuthenticatedUser(request);

    if (error || !user) {
      return apiError("UNAUTHENTICATED", "Authentication required to connect a mailbox.", 401);
    }

    const userId = user.id;
    let body: Record<string, any>;
    try {
      body = await request.json();
    } catch {
      return apiError("BAD_REQUEST", "Invalid JSON request body.", 400);
    }

    const { email, app_password, skip_test = false } = body;
    const cleanEmail = typeof email === "string" ? email.trim() : "";
    const cleanPassword = typeof app_password === "string" ? app_password.trim() : "";

    if (!cleanEmail || !cleanEmail.includes("@")) {
      return apiError("INVALID_EMAIL", "A valid Gmail address is required.", 400);
    }

    if (!cleanPassword) {
      return apiError("INVALID_PASSWORD", "Google App Password is required.", 400);
    }

    // Step 1: Real IMAP connection test & initial bounded message fetch unless skipped
    let testResult: any = null;
    if (!skip_test) {
      testResult = await testGmailImapConnection(cleanEmail, cleanPassword, {
        fetchMessages: true,
        includeBody: true,
        maxMessages: 25,
      });
      if (!testResult.success) {
        const errCode = testResult.error === "AUTHENTICATION_FAILED" ? "INVALID_PASSWORD" : "IMAP_ERROR";
        return apiError(
          errCode,
          testResult.message || "Failed to authenticate against Gmail IMAP.",
          400
        );
      }
    }

    // Step 2: Asymmetrically encrypt credential with Worker RSA Public Key
    let envelope: string;
    try {
      envelope = encryptMailboxCredentialAsymmetric(cleanPassword, userId);
    } catch (cryptoErr: any) {
      return apiError(
        "INTERNAL_ERROR",
        "Failed to encrypt credential envelope: " + (cryptoErr?.message || "Internal crypto error"),
        500
      );
    }

    // Step 3: Ensure worker row exists for this tenant
    let { data: worker } = await client
      .from("sentinel_workers")
      .select("id, desired_state, actual_state")
      .eq("user_id", userId)
      .limit(1)
      .maybeSingle();

    if (!worker) {
      const { data: newWorker, error: wkErr } = await client
        .from("sentinel_workers")
        .insert({
          user_id: userId,
          desired_state: "RUNNING",
          actual_state: "CREATED",
          poll_interval_seconds: 60,
        })
        .select("id, desired_state, actual_state")
        .single();

      if (wkErr) {
        return apiError("INTERNAL_ERROR", "Failed to create worker instance: " + wkErr.message, 500);
      }
      worker = newWorker;
    } else if (worker.desired_state !== "RUNNING") {
      await client
        .from("sentinel_workers")
        .update({ desired_state: "RUNNING", updated_at: new Date().toISOString() })
        .eq("id", worker.id)
        .eq("user_id", userId);
    }

    // Step 4: Upsert mailbox record
    const mbSafe = await client
      .from("sentinel_mailboxes_safe")
      .select("id, credential_version")
      .eq("user_id", userId)
      .limit(1)
      .maybeSingle();

    const existingMb = mbSafe?.data || null;
    const nextVersion = (existingMb?.credential_version || 0) + 1;
    let mailboxId: string | null = existingMb?.id || null;

    if (existingMb) {
      const { error: mbUpdErr } = await client
        .from("sentinel_mailboxes")
        .update({
          email_address: cleanEmail,
          provider: "gmail",
          imap_host: "imap.gmail.com",
          imap_port: 993,
          use_ssl: true,
          auth_mechanism: "APP_PASSWORD",
          is_active: true,
          updated_at: new Date().toISOString(),
        })
        .eq("id", existingMb.id)
        .eq("user_id", userId);

      const { error: rpcErr } = await client.rpc("rpc_set_encrypted_mailbox_credential", {
        p_worker_id: worker.id,
        p_ciphertext: envelope,
        p_credential_version: nextVersion,
        p_expected_previous_version: existingMb.credential_version || null,
      });

      if (mbUpdErr || rpcErr) {
        return apiError(
          "INTERNAL_ERROR",
          "Failed to update mailbox credential: " + (rpcErr?.message || mbUpdErr?.message || "Database error"),
          500
        );
      }
    } else {
      const { error: mbInsErr } = await client
        .from("sentinel_mailboxes")
        .insert({
          user_id: userId,
          worker_id: worker.id,
          provider: "gmail",
          email_address: cleanEmail,
          imap_host: "imap.gmail.com",
          imap_port: 993,
          use_ssl: true,
          auth_mechanism: "APP_PASSWORD",
          encrypted_credentials: envelope,
          credential_version: 1,
          is_active: true,
        });

      if (mbInsErr) {
        return apiError("INTERNAL_ERROR", "Failed to register mailbox in database: " + mbInsErr.message, 500);
      }

      const { data: newMbSafe } = await client
        .from("sentinel_mailboxes_safe")
        .select("id")
        .eq("user_id", userId)
        .limit(1)
        .maybeSingle();

      mailboxId = newMbSafe?.id || null;
    }

    const { data: verifiedMb, error: verifyErr } = await client
      .from("sentinel_mailboxes_safe")
      .select("id, email_address, provider, is_active")
      .eq("user_id", userId)
      .limit(1)
      .maybeSingle();

    if (verifyErr || !verifiedMb || !verifiedMb.is_active) {
      return apiError(
        "INTERNAL_ERROR",
        "Gmail credentials verified, but failed to persist mailbox association in database.",
        500
      );
    }
    mailboxId = verifiedMb.id;

    // Step 5: Ingest & forensically score real messages under RLS
    if (testResult?.messages && testResult.messages.length > 0) {
      const caseNumbers = testResult.messages.map((m: any) => `LIVE-${m.uid}`);
      const { data: existingCases } = await client
        .from("cases")
        .select("case_number")
        .eq("user_id", userId)
        .in("case_number", caseNumbers);

      const existingSet = new Set((existingCases || []).map((c: any) => c.case_number));
      const newMessages = testResult.messages.filter((m: any) => !existingSet.has(`LIVE-${m.uid}`));

      let geoCount = 0;
      for (const m of newMessages) {
        const rawSource =
          m.rawEmail ||
          `From: ${m.sender || "Unknown"}\nTo: ${m.recipient || cleanEmail}\nSubject: ${m.subject || "(No Subject)"}\nDate: ${m.date || new Date().toUTCString()}\nMessage-ID: ${m.messageId}\n\n`;

        const forensic = await analyzeEmailForensics(rawSource, {
          caseId: `LIVE-${m.uid}`,
          uid: String(m.uid),
          sourceMode: "live_mail",
          skipGeoIP: geoCount >= 5,
        });
        if (forensic.infrastructure_intel.is_identified) geoCount++;

        await persistCaseWithIndicators(client, userId, forensic, {
          source: "live_mail",
          source_mode: "LIVE_MAIL",
          message_uid: m.uid,
          message_id: m.messageId,
          raw_email: rawSource,
        });
      }

      if (mailboxId) {
        const highestUid = testResult.messages.reduce((max: number, m: any) => Math.max(max, m.uid), 0);
        const { data: existingCp } = await client
          .from("sentinel_checkpoints")
          .select("id")
          .eq("user_id", userId)
          .eq("mailbox_id", mailboxId)
          .limit(1)
          .maybeSingle();

        if (existingCp) {
          await client
            .from("sentinel_checkpoints")
            .update({
              last_processed_uid: highestUid,
              last_scan_timestamp: new Date().toISOString(),
            })
            .eq("id", existingCp.id);
        } else {
          await client
            .from("sentinel_checkpoints")
            .insert({
              user_id: userId,
              worker_id: worker.id,
              mailbox_id: mailboxId,
              folder_name: "INBOX",
              last_processed_uid: highestUid,
              last_scan_timestamp: new Date().toISOString(),
            });
        }
      }
    }

    return apiSuccess({
      success: true,
      message: "Mailbox linked successfully. Live Mail monitoring active.",
      state: "ACTIVE",
      connected: true,
      mailbox: {
        email_address: maskEmailAddress(cleanEmail),
        provider: "gmail",
        is_active: true,
      },
      worker: {
        id: worker.id,
        desired_state: "RUNNING",
      },
    });
  } catch (err: any) {
    return apiError("INTERNAL_ERROR", "Failed to connect mailbox: " + (err?.message || "Unknown error"), 500);
  }
}
