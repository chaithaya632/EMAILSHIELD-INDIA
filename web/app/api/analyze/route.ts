/**
 * web/app/api/analyze/route.ts
 * Authoritative Email Forensic Analysis API Endpoint for Single EML Upload, Sample Vectors, and Live Mail Inspection.
 * Evaluates all 11 forensic layers and persists sanitized incident case & indicators under caller's RLS.
 */

import { NextRequest } from "next/server";
import { getAuthenticatedUser } from "@/lib/supabase/route";
import { apiSuccess, apiError } from "@/lib/api-response";
import { analyzeEmailForensics } from "@/lib/forensic-engine";
import { persistCaseWithIndicators } from "@/lib/case-helpers";

export const maxDuration = 30;

function getSampleFallback(sampleId: string): string {
  const now = new Date().toUTCString();
  if (sampleId.includes("upi") || sampleId.includes("indian")) {
    return `From: billing.alerts@mahavitaran-notice.co.in\nTo: customer@mumbai-residence.in\nSubject: ELECTRICITY BILL NOTICE: Power Disconnection by 9:30 PM Tonight\nDate: ${now}\nReturn-Path: <bounce@mahavitaran-notice.co.in>\nAuthentication-Results: spf=softfail smtp.mailfrom=mahavitaran-notice.co.in; dkim=fail; dmarc=fail\nReceived: from relay-1.mahavitaran-notice.co.in ([45.154.255.88]) by mx.google.com with ESMTPS; ${now}\n\nDear Consumer,\nYour electricity will be disconnected tonight at 9:30 PM. Pay overdue amount immediately to UPI: mahavitaran.recovery@okhdfcbank or electricity.billdesk@paytm. NEFT to IFSC: SBIN0001234 A/C: 987654321098.`;
  }
  if (sampleId.includes("quishing")) {
    return `From: "Accounts Payable" <billing@qr-invoice-verify.top>\nTo: finance@enterprise.in\nSubject: Urgent: Scan QR Code to Confirm Vendor Payment Invoice #8842\nDate: ${now}\nReturn-Path: <bounce@qr-invoice-verify.top>\nAuthentication-Results: spf=fail; dkim=none; dmarc=fail\nReceived: from tor-exit.anon ([185.220.101.5]) by mx.google.com with ESMTPS; ${now}\nContent-Type: text/html; charset="utf-8"\n\n<p>Please scan the QR code attached below to complete KYC payment verification within 24 hours.</p><img src="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==" />`;
  }
  if (sampleId.includes("malware")) {
    return `From: "Traffic E-Challan Alert" <notice@echallan-parivahan-update.xyz>\nTo: citizen@india.in\nSubject: Pending Traffic E-Challan Notice - Download Receipt APK\nDate: ${now}\nReturn-Path: <mailer@echallan-parivahan-update.xyz>\nAuthentication-Results: spf=fail; dkim=fail; dmarc=fail\nReceived: from c2-relay.net ([194.165.16.11]) by mx.google.com with ESMTPS; ${now}\nContent-Type: multipart/mixed; boundary="BOUNDARY123"\n\n--BOUNDARY123\nContent-Type: text/plain\n\nDownload and install the attached e-challan penalty document to avoid court summons.\n\n--BOUNDARY123\nContent-Disposition: attachment; filename="EChallan_Receipt_2026.apk"\n\nTVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n--BOUNDARY123--`;
  }
  if (sampleId.includes("clean")) {
    return `From: alerts@icicibank.com\nTo: user@verified-customer.in\nSubject: Monthly Account Statement Available\nDate: ${now}\nReturn-Path: <alerts@icicibank.com>\nAuthentication-Results: spf=pass smtp.mailfrom=icicibank.com; dkim=pass header.d=icicibank.com; dmarc=pass\nReceived: from mail.icicibank.com ([203.199.198.1]) by mx.google.com with ESMTPS; ${now}\n\nDear Customer,\nYour electronic monthly statement is ready for download in your NetBanking portal.`;
  }
  return `From: "PayPal Security Alert" <service@paypa1-security-verification.com>\nTo: target@victim.org\nSubject: Urgent: Verify Account Suspended within 24 hours\nDate: ${now}\nReturn-Path: <bounce@unaligned-attacker.com>\nAuthentication-Results: spf=pass (sender IP is 185.220.101.5) smtp.mailfrom=unaligned-attacker.com; dkim=pass header.d=unaligned-attacker.com\nReceived: from evil-mta.net ([185.220.101.5]) by mx.google.com with ESMTPS; ${now}\n\nDear Customer,\nYour PayPal account will be suspended within 24 hours. Complete verification immediately at http://paypal-account-verification-alert.top/auth/verify or send fee via UPI: security.verify@oksbi.`;
}

export async function POST(request: NextRequest) {
  try {
    const { user, client, error } = await getAuthenticatedUser(request);

    if (error || !user) {
      return apiError("UNAUTHENTICATED", "Authentication required to analyze emails.", 401);
    }

    const contentType = request.headers.get("content-type") || "";
    let emailRaw = "";
    let sourceMode = "UPLOAD";
    let liveMessageUid: string | null = null;

    if (contentType.includes("multipart/form-data")) {
      const formData = await request.formData();
      const file = formData.get("file") as File | null;

      if (!file) {
        return apiError("INVALID_EMAIL", "No email file provided in form data.", 400);
      }

      if (file.size > 10 * 1024 * 1024) {
        return apiError("PAYLOAD_TOO_LARGE", "File size exceeds 10MB maximum limit.", 413);
      }

      // Serverless payload boundary check (> 4.5MB)
      if (file.size > 4.5 * 1024 * 1024) {
        return apiSuccess({
          requires_storage_upload: true,
          message: "File exceeds 4.5MB direct API limit. Split or strip oversized attachments below 4.5MB for serverless inspection.",
          max_direct_size: 4.5 * 1024 * 1024,
        });
      }

      emailRaw = await file.text();
    } else {
      let body: Record<string, any> = {};
      try {
        body = await request.json();
      } catch {
        return apiError("BAD_REQUEST", "Invalid JSON payload.", 400);
      }

      if (body.sample_id) {
        sourceMode = "SAMPLE";
        const sampleId = String(body.sample_id).toLowerCase();
        const sampleMap: Record<string, string> = {
          paypal: "phishing.eml",
          phishing: "phishing.eml",
          upi: "indian_extortion_upi.eml",
          indian_extortion: "indian_extortion_upi.eml",
          quishing: "quishing_invoice.eml",
          malware: "malware_lure.eml",
          clean: "clean.eml",
        };
        const sampleFile = sampleMap[sampleId] || "phishing.eml";

        try {
          const fs = await import("fs");
          const path = await import("path");
          const possiblePaths = [
            path.join(process.cwd(), "samples", sampleFile),
            path.join(process.cwd(), "..", "samples", sampleFile),
          ];
          for (const p of possiblePaths) {
            if (fs.existsSync(p)) {
              emailRaw = fs.readFileSync(p, "utf-8");
              break;
            }
          }
        } catch {
          // Fallback below
        }

        if (!emailRaw) {
          emailRaw = getSampleFallback(sampleId);
        }
      } else if (body.message_uid) {
        sourceMode = "LIVE_MAIL";
        liveMessageUid = String(body.message_uid);

        const { data: c } = await client
          .from("cases")
          .select("*")
          .eq("user_id", user.id)
          .or(`case_number.eq.LIVE-${liveMessageUid},case_number.eq.${liveMessageUid}`)
          .limit(1)
          .maybeSingle();

        if (!c) {
          return apiError("NOT_FOUND", "Live mail message not found or unauthorized.", 404);
        }

        const raw = c.raw_json || {};
        emailRaw =
          raw.raw_email ||
          raw.headers_text ||
          `From: ${c.sender || raw.sender || "unknown@mail.com"}\nTo: ${user.email || "soc@emailshield.in"}\nSubject: ${c.subject || raw.subject || "Live Message"}\nDate: ${raw.date || c.created_at || new Date().toUTCString()}\nMessage-ID: <live-${liveMessageUid}@emailshield.in>\n\n${raw.body_preview || `Live Monitored Email UID ${liveMessageUid}.`}`;
      } else if (body.email_text) {
        sourceMode = "PASTE";
        emailRaw = String(body.email_text);
      } else {
        return apiError("VALIDATION_ERROR", "Provide file, sample_id, message_uid, or email_text.", 400);
      }
    }

    if (!emailRaw.trim()) {
      return apiError("INVALID_EMAIL", "Email content is empty.", 422);
    }

    const forensic = await analyzeEmailForensics(emailRaw, {
      uid: liveMessageUid || undefined,
      sourceMode,
    });

    await persistCaseWithIndicators(client, user.id, forensic, {
      source_mode: sourceMode,
      live_message_uid: liveMessageUid,
      raw_email: emailRaw,
    });

    return apiSuccess(forensic);
  } catch (err: any) {
    return apiError("INTERNAL_ERROR", "An error occurred during email forensic analysis: " + (err?.message || "Unknown error"), 500);
  }
}
