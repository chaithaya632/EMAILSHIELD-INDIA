/**
 * web/lib/case-helpers.ts
 * Shared helpers for case persistence, indicator mapping under RLS,
 * JSON body parsing, and email masking.
 */

import { NextRequest } from "next/server";
import type { ForensicResult } from "@/lib/forensic-engine";

export function maskEmailAddress(email: string): string {
  if (!email || !email.includes("@")) return email || "";
  const [local, domain] = email.split("@");
  if (!local) return `***@${domain}`;
  if (local.length <= 2) return `${local[0]}***@${domain}`;
  return `${local.slice(0, 2)}***${local.slice(-1)}@${domain}`;
}

export async function parseJsonBody<T = Record<string, any>>(request: NextRequest): Promise<{ ok: true; data: T } | { ok: false }> {
  try {
    const data = (await request.json()) as T;
    if (!data || typeof data !== "object") {
      return { ok: false };
    }
    return { ok: true, data };
  } catch {
    return { ok: false };
  }
}

const INDICATOR_TYPE_MAP: Record<string, string> = {
  ip: "IP",
  url: "URL",
  email: "Email",
  domain: "Domain",
  hash: "Hash",
  upi: "UPI",
  bank_account: "Bank_Account",
};

export function buildCaseInsertPayload(
  userId: string,
  forensic: ForensicResult,
  extra?: { source_mode?: string; live_message_uid?: string | number | null; raw_email?: string; message_uid?: number; message_id?: string; source?: string }
) {
  const safeRawEmail = extra?.raw_email ? extra.raw_email.slice(0, 32768) : undefined;
  return {
    case_number: forensic.case_id,
    user_id: userId,
    subject: forensic.subject || "No Subject",
    sender: forensic.sender || "Unknown",
    threat_verdict: forensic.threat_verdict,
    risk_score: String(forensic.risk_score),
    verdict_confidence: forensic.verdict_confidence ?? 85,
    case_severity: forensic.case_severity,
    sha256: forensic.sha256,
    content_type: "message/rfc822",
    created_at: new Date().toISOString(),
    status: "Open",
    assigned_investigator: extra?.source === "live_mail" ? "Live Mail Monitor" : "Forensic Engine",
    analyst_notes: forensic.plain_language_summary,
    raw_json: {
      ...forensic,
      ...(extra?.source_mode ? { source_mode: extra.source_mode } : {}),
      ...(extra?.live_message_uid !== undefined ? { live_message_uid: extra.live_message_uid } : {}),
      ...(extra?.message_uid !== undefined ? { message_uid: extra.message_uid } : {}),
      ...(extra?.message_id ? { message_id: extra.message_id } : {}),
      ...(extra?.source ? { source: extra.source } : {}),
      ...(safeRawEmail ? { raw_email: safeRawEmail } : {}),
    },
  };
}

export async function insertIndicatorsForCase(
  client: any,
  userId: string,
  caseUuid: string,
  forensic: ForensicResult
): Promise<void> {
  if (!caseUuid || !Array.isArray(forensic.indicators) || forensic.indicators.length === 0) return;
  const rows: Array<{ case_id: string; user_id: string; type: string; value: string; source: string }> = [];
  const seen = new Set<string>();

  for (const ind of forensic.indicators) {
    const dbType = INDICATOR_TYPE_MAP[String(ind.type).toLowerCase()];
    const val = String(ind.value || "").trim().slice(0, 500);
    if (!dbType || !val) continue;
    const key = `${dbType}:${val}`;
    if (seen.has(key)) continue;
    seen.add(key);
    rows.push({
      case_id: caseUuid,
      user_id: userId,
      type: dbType,
      value: val,
      source: String(ind.source || "Body/Headers").slice(0, 120),
    });
  }

  if (rows.length > 0) {
    await client.from("indicators").insert(rows.slice(0, 100));
  }
}

export async function persistCaseWithIndicators(
  client: any,
  userId: string,
  forensic: ForensicResult,
  extra?: Parameters<typeof buildCaseInsertPayload>[2]
): Promise<{ ok: boolean; id?: string; error?: string }> {
  const record = buildCaseInsertPayload(userId, forensic, extra);
  const { data, error } = await client
    .from("cases")
    .insert(record)
    .select("id")
    .maybeSingle();

  if (error) {
    return { ok: false, error: error.message };
  }

  if (data?.id) {
    try {
      await insertIndicatorsForCase(client, userId, data.id, forensic);
    } catch {
      // Non-fatal: case itself persisted cleanly
    }
  }

  return { ok: true, id: data?.id };
}
