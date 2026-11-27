/**
 * web/app/api/soc/dashboard/route.ts
 * Consolidated SOC Dashboard endpoint.
 * Executes concurrent queries under PostgreSQL Row-Level Security (RLS)
 * using the caller's request-scoped Supabase client.
 */

import { NextRequest } from "next/server";
import { getAuthenticatedUser } from "@/lib/supabase/route";
import { apiSuccess, apiError } from "@/lib/api-response";
import { maskEmailAddress } from "@/lib/case-helpers";

export async function GET(request: NextRequest) {
  try {
    const { user, client, error } = await getAuthenticatedUser(request);

    if (error || !user) {
      return apiError("UNAUTHENTICATED", "Authentication required to view SOC Dashboard.", 401);
    }

    const userId = user.id;

    // Concurrent server-side authorized queries under PostgreSQL RLS (using sentinel_mailboxes_safe view)
    const [
      mailboxRes,
      workerRes,
      checkpointRes,
      casesRes,
      alertsRes,
    ] = await Promise.all([
      client.from("sentinel_mailboxes_safe").select("id, email_address, provider, is_active").eq("user_id", userId).limit(1).maybeSingle(),
      client.from("sentinel_workers").select("id, desired_state, actual_state, last_heartbeat").eq("user_id", userId).limit(1).maybeSingle(),
      client.from("sentinel_checkpoints").select("id, last_processed_uid, last_scan_timestamp").eq("user_id", userId).limit(1).maybeSingle(),
      client
        .from("cases")
        .select("id, case_number, subject, sender, threat_verdict, case_severity, risk_score, created_at, status")
        .eq("user_id", userId)
        .order("created_at", { ascending: false })
        .limit(100),
      client
        .from("sentinel_alerts")
        .select("id, channel, is_enabled")
        .eq("user_id", userId)
        .limit(20),
    ]);

    if (casesRes.error) {
      return apiError("INTERNAL_ERROR", "Failed to load SOC cases from database.", 500);
    }

    const mailbox = mailboxRes.data || null;
    const worker = workerRes.data || null;
    const checkpoint = checkpointRes.data || null;
    const cases = (casesRes.data || []).map((c: any) => ({
      ...c,
      case_id: c.case_number || c.id,
      verdict: c.threat_verdict || "CLEAN",
      severity: c.case_severity || "LOW",
    }));

    const totalCases = cases.length;
    let critical = 0;
    let high = 0;
    let suspicious = 0;
    let clean = 0;

    const timelineMap = new Map<string, { date: string; count: number; threats: number }>();

    for (const c of cases) {
      const v = String(c.verdict || "").toUpperCase();
      const sev = String(c.case_severity || "").toUpperCase();
      const isThreat = v.includes("MALICIOUS") || v.includes("HIGH") || v.includes("CRITICAL") || v.includes("SUSPICIOUS") || sev === "CRITICAL" || sev === "HIGH";

      if (sev === "CRITICAL" || v.includes("CRITICAL")) {
        critical++;
      } else if (sev === "HIGH" || v.includes("HIGH") || v.includes("MALICIOUS")) {
        high++;
      } else if (sev === "MEDIUM" || v.includes("SUSPICIOUS") || v.includes("MEDIUM")) {
        suspicious++;
      } else {
        clean++;
      }

      const dayKey = c.created_at ? String(c.created_at).slice(0, 10) : "Unknown";
      const existing = timelineMap.get(dayKey) || { date: dayKey, count: 0, threats: 0 };
      existing.count += 1;
      if (isThreat) existing.threats += 1;
      timelineMap.set(dayKey, existing);
    }

    const highCritical = critical + high;
    const threatRatio = totalCases > 0 ? ((highCritical + suspicious) / totalCases) * 100 : 0;

    const demoPrefixes = ["CASE-ISO-", "CASE-DEMO-", "CASE-TEST-", "TEST-"];
    const triageQueue = cases
      .filter(
        (c: any) =>
          !demoPrefixes.some((p) => String(c.case_id).startsWith(p)) &&
          String(c.status || "").toUpperCase() !== "CLOSED" &&
          String(c.status || "").toUpperCase() !== "RESOLVED"
      )
      .slice(0, 10);

    const threatTimeline = Array.from(timelineMap.values())
      .sort((a, b) => a.date.localeCompare(b.date))
      .slice(-14);

    const activeAlerts = (alertsRes.data || []).filter((a: any) => a.is_enabled).length;

    return apiSuccess({
      kpis: {
        total_analyzed: totalCases,
        high_critical: highCritical,
        critical,
        high,
        suspicious,
        clean,
        threat_ratio: Number(threatRatio.toFixed(1)),
        alerts_configured: activeAlerts,
      },
      threat_timeline: threatTimeline,
      mailbox: mailbox
        ? {
            id: mailbox.id,
            email_address: maskEmailAddress(mailbox.email_address),
            provider: mailbox.provider,
            is_active: mailbox.is_active,
          }
        : null,
      worker: worker
        ? {
            id: worker.id,
            desired_state: worker.desired_state,
            actual_state: worker.actual_state,
            last_heartbeat: worker.last_heartbeat,
          }
        : null,
      checkpoint: checkpoint
        ? {
            last_uid: checkpoint.last_processed_uid ?? 0,
            last_poll_time: checkpoint.last_scan_timestamp || null,
          }
        : null,
      recent_activity: cases.slice(0, 5),
      triage_queue: triageQueue,
    });
  } catch (err: any) {
    return apiError("INTERNAL_ERROR", "Failed to load dashboard metrics.", 500);
  }
}
