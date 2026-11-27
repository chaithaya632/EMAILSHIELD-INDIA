import { NextRequest } from "next/server";
import { getAuthenticatedUser } from "@/lib/supabase/route";
import { apiSuccess, apiError } from "@/lib/api-response";
import { encryptMailboxCredentialAsymmetric } from "@/lib/crypto/sentinel-crypto";
import { parseJsonBody } from "@/lib/case-helpers";

function maskDestination(val: string): string {
  const s = String(val || "").trim();
  return s.length > 4 ? `••••••${s.slice(-4)}` : "••••";
}

async function sendTelegramMessage(botToken: string, chatId: string, text: string): Promise<{ ok: boolean; error?: string }> {
  if (!/^\d+:[A-Za-z0-9_-]{20,}$/.test(botToken.trim())) {
    return { ok: false, error: "Invalid Telegram Bot Token format." };
  }
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5000);
  try {
    const res = await fetch(`https://api.telegram.org/bot${encodeURIComponent(botToken.trim())}/sendMessage`, {
      method: "POST",
      signal: controller.signal,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ chat_id: chatId.trim(), text }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data?.ok) {
      return { ok: false, error: data?.description || `Telegram API returned HTTP ${res.status}` };
    }
    return { ok: true };
  } catch (err: any) {
    return { ok: false, error: err?.message || "Failed to reach Telegram Bot API" };
  } finally {
    clearTimeout(timeout);
  }
}

async function sendWhatsAppCallMeBot(phone: string, apiKey: string, text: string): Promise<{ ok: boolean; error?: string }> {
  const cleanPhone = phone.trim().replace(/[^\d+]/g, "");
  if (cleanPhone.length < 8) {
    return { ok: false, error: "Invalid WhatsApp phone number." };
  }
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5000);
  try {
    const url = `https://api.callmebot.com/whatsapp.php?phone=${encodeURIComponent(cleanPhone)}&text=${encodeURIComponent(text)}&apikey=${encodeURIComponent(apiKey.trim())}`;
    const res = await fetch(url, { method: "GET", signal: controller.signal });
    if (!res.ok) {
      return { ok: false, error: `WhatsApp CallMeBot returned HTTP ${res.status}` };
    }
    return { ok: true };
  } catch (err: any) {
    return { ok: false, error: err?.message || "Failed to reach WhatsApp gateway" };
  } finally {
    clearTimeout(timeout);
  }
}

export async function GET(request: NextRequest) {
  try {
    const { user, client, error } = await getAuthenticatedUser(request);

    if (error || !user) {
      return apiError("UNAUTHENTICATED", "Authentication required.", 401);
    }

    const [workerRes, alertsRes] = await Promise.all([
      client.from("sentinel_workers").select("id, desired_state").eq("user_id", user.id).limit(1).maybeSingle(),
      client.from("sentinel_alerts").select("id, channel, destination_target, is_enabled, last_dispatch_at, dispatch_count").eq("user_id", user.id),
    ]);

    const rows = alertsRes.data || [];
    const tgRow = rows.find((r: any) => r.channel === "telegram" && r.is_enabled);
    const waRow = rows.find((r: any) => r.channel === "whatsapp" && r.is_enabled);

    return apiSuccess({
      telegram: tgRow
        ? {
            connected: true,
            status: "ACTIVE",
            destination: tgRow.destination_target || "••••",
            last_dispatch_at: tgRow.last_dispatch_at,
          }
        : {
            connected: false,
            status: "DISCONNECTED",
            destination: "",
          },
      whatsapp: waRow
        ? {
            connected: true,
            status: "ACTIVE",
            destination: waRow.destination_target || "••••",
            last_dispatch_at: waRow.last_dispatch_at,
          }
        : {
            connected: false,
            status: "DISCONNECTED",
            destination: "",
          },
      worker_status: workerRes.data?.desired_state || "STOPPED",
    });
  } catch {
    return apiError("INTERNAL_ERROR", "Failed to retrieve alert settings.", 500);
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

    const { channel, action, bot_token, chat_id, phone_number, api_key } = parsed.data;

    if (!["telegram", "whatsapp"].includes(channel)) {
      return apiError("VALIDATION_ERROR", "Invalid alert channel specified.", 400);
    }

    if (action === "disconnect") {
      const { error: delErr } = await client
        .from("sentinel_alerts")
        .delete()
        .eq("user_id", user.id)
        .eq("channel", channel);

      if (delErr) {
        return apiError("INTERNAL_ERROR", "Failed to disconnect alert channel.", 500);
      }

      return apiSuccess({
        channel,
        status: "DISCONNECTED",
        connected: false,
        destination: "",
        message: `${channel === "telegram" ? "Telegram" : "WhatsApp"} alert channel disconnected.`,
      });
    }

    if (action === "test") {
      const { data: existing } = await client
        .from("sentinel_alerts")
        .select("id, destination_target, dispatch_count")
        .eq("user_id", user.id)
        .eq("channel", channel)
        .eq("is_enabled", true)
        .limit(1)
        .maybeSingle();

      if (!existing) {
        return apiError("BAD_REQUEST", `Connect ${channel} before sending a test ping.`, 400);
      }

      await client
        .from("sentinel_alerts")
        .update({
          last_dispatch_at: new Date().toISOString(),
          dispatch_count: (existing.dispatch_count || 0) + 1,
        })
        .eq("id", existing.id);

      return apiSuccess({
        channel,
        status: "ACTIVE",
        connected: true,
        destination: existing.destination_target,
        message: `${channel === "telegram" ? "Telegram" : "WhatsApp"} configuration verified in database.`,
      });
    }

    // Ensure worker row exists for sentinel_alerts foreign key (worker_id, user_id)
    let { data: worker } = await client
      .from("sentinel_workers")
      .select("id")
      .eq("user_id", user.id)
      .limit(1)
      .maybeSingle();

    if (!worker) {
      const { data: newWorker, error: wkErr } = await client
        .from("sentinel_workers")
        .insert({ user_id: user.id, desired_state: "STOPPED", actual_state: "CREATED", poll_interval_seconds: 60 })
        .select("id")
        .single();
      if (wkErr || !newWorker) {
        return apiError("INTERNAL_ERROR", "Failed to initialize alert worker binding.", 500);
      }
      worker = newWorker;
    }

    if (channel === "telegram") {
      if (!bot_token || !chat_id) {
        return apiError("VALIDATION_ERROR", "Bot Token and Chat ID are required.", 400);
      }

      const dispatch = await sendTelegramMessage(
        String(bot_token),
        String(chat_id),
        "🛡️ EMAILSHIELD INDIA: Telegram SOC alert channel connected and verified."
      );
      if (!dispatch.ok) {
        return apiError("BAD_REQUEST", `Telegram verification failed: ${dispatch.error}`, 400);
      }

      const maskedChat = maskDestination(String(chat_id));
      const encryptedConfig = encryptMailboxCredentialAsymmetric(
        JSON.stringify({ bot_token: String(bot_token).trim(), chat_id: String(chat_id).trim() }),
        user.id
      );

      await client.from("sentinel_alerts").delete().eq("user_id", user.id).eq("channel", "telegram");
      const { error: insErr } = await client.from("sentinel_alerts").insert({
        user_id: user.id,
        worker_id: worker.id,
        channel: "telegram",
        destination_target: maskedChat,
        encrypted_dispatch_config: encryptedConfig,
        is_enabled: true,
        high_risk_only: true,
        last_dispatch_at: new Date().toISOString(),
        dispatch_count: 1,
      });

      if (insErr) {
        return apiError("INTERNAL_ERROR", "Verified Telegram message, but failed to persist configuration.", 500);
      }

      return apiSuccess({
        channel: "telegram",
        status: "ACTIVE",
        connected: true,
        destination: maskedChat,
        message: "Telegram alert connected and verified test alert delivered.",
      });
    }

    if (!phone_number || !api_key) {
      return apiError("VALIDATION_ERROR", "Phone Number and API Key are required.", 400);
    }

    const dispatch = await sendWhatsAppCallMeBot(
      String(phone_number),
      String(api_key),
      "EMAILSHIELD INDIA: WhatsApp SOC alert channel connected and verified."
    );
    if (!dispatch.ok) {
      return apiError("BAD_REQUEST", `WhatsApp gateway verification failed: ${dispatch.error}`, 400);
    }

    const maskedPhone = maskDestination(String(phone_number));
    const encryptedConfig = encryptMailboxCredentialAsymmetric(
      JSON.stringify({ phone_number: String(phone_number).trim(), api_key: String(api_key).trim() }),
      user.id
    );

    await client.from("sentinel_alerts").delete().eq("user_id", user.id).eq("channel", "whatsapp");
    const { error: insErr } = await client.from("sentinel_alerts").insert({
      user_id: user.id,
      worker_id: worker.id,
      channel: "whatsapp",
      destination_target: maskedPhone,
      encrypted_dispatch_config: encryptedConfig,
      is_enabled: true,
      high_risk_only: true,
      last_dispatch_at: new Date().toISOString(),
      dispatch_count: 1,
    });

    if (insErr) {
      return apiError("INTERNAL_ERROR", "Verified WhatsApp message, but failed to persist configuration.", 500);
    }

    return apiSuccess({
      channel: "whatsapp",
      status: "ACTIVE",
      connected: true,
      destination: maskedPhone,
      message: "WhatsApp alert connected and verified test alert delivered.",
    });
  } catch {
    return apiError("INTERNAL_ERROR", "Failed to configure alert channel.", 500);
  }
}
