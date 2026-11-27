import { NextRequest } from "next/server";
import { getAuthenticatedUser } from "@/lib/supabase/route";
import { apiSuccess, apiError } from "@/lib/api-response";
import { maskEmailAddress, parseJsonBody } from "@/lib/case-helpers";

export async function GET(request: NextRequest) {
  try {
    const { user, client, error } = await getAuthenticatedUser(request);

    if (error || !user) {
      return apiError("UNAUTHENTICATED", "Authentication required.", 401);
    }

    const [mbSafe, wkRes, cpRes, alertsRes, profileRes] = await Promise.all([
      client
        .from("sentinel_mailboxes_safe")
        .select("id, email_address, provider, is_active")
        .eq("user_id", user.id)
        .limit(1)
        .maybeSingle(),
      client
        .from("sentinel_workers")
        .select("id, desired_state, actual_state, poll_interval_seconds, last_heartbeat")
        .eq("user_id", user.id)
        .limit(1)
        .maybeSingle(),
      client
        .from("sentinel_checkpoints")
        .select("last_processed_uid, last_scan_timestamp")
        .eq("user_id", user.id)
        .limit(1)
        .maybeSingle(),
      client
        .from("sentinel_alerts")
        .select("channel, destination_target, is_enabled")
        .eq("user_id", user.id),
      client
        .from("profiles")
        .select("display_name")
        .eq("id", user.id)
        .maybeSingle(),
    ]);

    const mailboxData = !mbSafe.error && mbSafe.data
      ? { ...mbSafe.data, email_address: maskEmailAddress(mbSafe.data.email_address) }
      : null;

    const alertRows = alertsRes.data || [];
    const tg = alertRows.find((a: any) => a.channel === "telegram" && a.is_enabled);
    const wa = alertRows.find((a: any) => a.channel === "whatsapp" && a.is_enabled);

    return apiSuccess({
      profile: {
        email: user.email || "Unknown",
        name: profileRes.data?.display_name || user.user_metadata?.full_name || "SOC Analyst",
        role: user.user_metadata?.role || "analyst",
      },
      mailbox: mailboxData,
      worker: wkRes.data || null,
      checkpoint: cpRes.data
        ? {
            last_uid: cpRes.data.last_processed_uid ?? 0,
            last_scan_timestamp: cpRes.data.last_scan_timestamp || null,
          }
        : null,
      alerts: {
        telegram: Boolean(tg),
        whatsapp: Boolean(wa),
      },
    });
  } catch {
    return apiError("INTERNAL_ERROR", "Failed to retrieve settings.", 500);
  }
}

export async function POST(request: NextRequest) {
  try {
    const { user, client, error } = await getAuthenticatedUser(request);

    if (error || !user) {
      return apiError("UNAUTHENTICATED", "Authentication required.", 401);
    }

    const parsed = await parseJsonBody(request);
    if (!parsed.ok) {
      return apiError("BAD_REQUEST", "Invalid JSON payload.", 400);
    }

    const { action, desired_state, poll_interval_seconds } = parsed.data;

    if (action === "set_worker_state") {
      if (!["RUNNING", "STOPPED"].includes(desired_state)) {
        return apiError("VALIDATION_ERROR", "Invalid desired_state. Must be RUNNING or STOPPED.", 400);
      }

      const payload: Record<string, any> = {
        user_id: user.id,
        desired_state,
        updated_at: new Date().toISOString(),
      };

      if (poll_interval_seconds !== undefined) {
        const secs = Number(poll_interval_seconds);
        if (!Number.isFinite(secs) || secs < 30 || secs > 3600) {
          return apiError("VALIDATION_ERROR", "poll_interval_seconds must be between 30 and 3600.", 400);
        }
        payload.poll_interval_seconds = Math.round(secs);
      }

      const { data, error: updError } = await client
        .from("sentinel_workers")
        .upsert(payload, { onConflict: "user_id" })
        .select()
        .single();

      if (updError) {
        return apiError("INTERNAL_ERROR", "Failed to update worker state.", 500);
      }

      return apiSuccess({
        message: `Worker desired state updated to ${desired_state}.`,
        worker: data,
      });
    }

    if (action === "set_poll_interval") {
      const secs = Number(poll_interval_seconds);
      if (!Number.isFinite(secs) || secs < 30 || secs > 3600) {
        return apiError("VALIDATION_ERROR", "poll_interval_seconds must be between 30 and 3600.", 400);
      }

      const { data, error: updError } = await client
        .from("sentinel_workers")
        .upsert({
          user_id: user.id,
          poll_interval_seconds: Math.round(secs),
          updated_at: new Date().toISOString(),
        }, { onConflict: "user_id" })
        .select()
        .single();

      if (updError) {
        return apiError("INTERNAL_ERROR", "Failed to update poll interval.", 500);
      }

      return apiSuccess({
        message: `Poll interval updated to ${Math.round(secs)}s.`,
        worker: data,
      });
    }

    return apiError("VALIDATION_ERROR", "Unsupported settings action.", 400);
  } catch {
    return apiError("INTERNAL_ERROR", "Failed to execute settings action.", 500);
  }
}
