// web/app/alerts/page.tsx
"use client";

import { useEffect, useState, useCallback } from "react";
import { fetchAlerts, connectAlert, disconnectAlert, testAlert } from "@/lib/api";
import type { AlertConfig } from "@/lib/types/soc";
import { Card, CardHeader } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { StatusBadge } from "@/components/ui/Badge";
import { Modal, ConfirmDialog } from "@/components/ui/Modal";
import { SkeletonCard } from "@/components/ui/Skeleton";
import { ErrorState } from "@/components/ui/States";
import { useToast } from "@/components/ui/Toast";
import { Header } from "@/components/Header";
import { maskValue } from "@/lib/constants";
import {
  Send,
  MessageCircle,
  Bell,
  Lock,
  Plug,
  Unplug,
  RefreshCw,
} from "lucide-react";

const PROVIDER_LABELS: Record<string, string> = {
  telegram: "Telegram Security Bot",
  whatsapp: "WhatsApp Gateway",
};

const PROVIDER_SHORT_LABELS: Record<string, string> = {
  telegram: "Telegram",
  whatsapp: "WhatsApp",
};

export default function AlertsPage() {
  const [alerts, setAlerts] = useState<AlertConfig[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(false);
  const [connectModal, setConnectModal] = useState<string | null>(null);
  const [connectForm, setConnectForm] = useState<Record<string, string>>({});
  const [connecting, setConnecting] = useState(false);
  const [disconnectTarget, setDisconnectTarget] = useState<string | null>(null);
  const [testing, setTesting] = useState<string | null>(null);

  const { show } = useToast();

  const load = useCallback(() => {
    setLoading(true);
    setError(false);
    fetchAlerts()
      .then(setAlerts)
      .catch(() => setError(true))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const handleConnect = () => {
    if (!connectModal) return;
    const providerName = PROVIDER_SHORT_LABELS[connectModal] ?? connectModal;
    setConnecting(true);
    connectAlert(connectModal, connectForm)
      .then(() => {
        show("success", `${providerName} alert integration configured`);
        // Clear sensitive form state immediately after submission
        setConnectModal(null);
        setConnectForm({});
        load();
      })
      .catch((err: any) => show("error", err?.message || `Failed to connect ${providerName}`))
      .finally(() => setConnecting(false));
  };

  const handleDisconnect = () => {
    if (!disconnectTarget) return;
    const providerName = PROVIDER_SHORT_LABELS[disconnectTarget] ?? disconnectTarget;
    disconnectAlert(disconnectTarget)
      .then(() => {
        show("success", `${providerName} channel disconnected`);
        setDisconnectTarget(null);
        load();
      })
      .catch((err: any) => show("error", err?.message || "Failed to disconnect channel"));
  };

  const handleTest = (provider: string) => {
    const providerName = PROVIDER_SHORT_LABELS[provider] ?? provider;
    setTesting(provider);
    testAlert(provider)
      .then(() => show("success", `Verified alert channel configuration for ${providerName}`))
      .catch((err: any) => show("error", err?.message || "Failed to verify alert channel"))
      .finally(() => setTesting(null));
  };

  const providerIcons: Record<string, typeof Send> = {
    telegram: Send,
    whatsapp: MessageCircle,
  };

  return (
    <div className="flex flex-col flex-1 min-w-0">
      <Header
        title="Mobile Alerts"
        description="Encrypted incident dispatch to Telegram Security Bot and WhatsApp Gateway"
        actions={
          <Button variant="secondary" size="sm" onClick={load} disabled={loading}>
            <RefreshCw className="h-4 w-4" strokeWidth={1.5} />
            <span>Refresh</span>
          </Button>
        }
      />

      <div className="p-6 lg:p-8 max-w-[1440px] mx-auto w-full space-y-6 flex-1 animate-fade-in">
        {loading ? (
          <SkeletonCard lines={6} />
        ) : error ? (
          <ErrorState type="unavailable" onRetry={load} />
        ) : (
          <>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
              {alerts.map((alert) => {
                const Icon = providerIcons[alert.provider] ?? Bell;
                const label = PROVIDER_LABELS[alert.provider] ?? alert.provider;
                const isTesting = testing === alert.provider;
                return (
                  <Card key={alert.provider} surface={2}>
                    <CardHeader
                      title={label}
                      subtitle="Encrypted mobile channel"
                      action={<StatusBadge status={alert.status} />}
                    />
                    <div className="space-y-4">
                      <div className="flex items-center gap-3">
                        <div className="p-2 rounded-lg bg-soc-surface-3">
                          <Icon className="h-4 w-4 text-slate-300" strokeWidth={1.5} />
                        </div>
                        <div className="flex-1">
                          <p className="text-xs text-slate-400">Channel state</p>
                          <p
                            className={`text-sm font-medium mt-1 ${
                              alert.connected ? "text-status-connected" : "text-slate-400"
                            }`}
                          >
                            {alert.connected ? "Connected" : "Not configured"}
                          </p>
                        </div>
                      </div>

                      {alert.connected && alert.destination && (
                        <div>
                          <p className="text-xs text-slate-400 mb-1">Destination</p>
                          <div className="flex items-center gap-2">
                            <Lock className="h-4 w-4 text-slate-400 shrink-0" strokeWidth={1.5} />
                            <span className="text-sm font-mono tabular-nums text-slate-300">
                              {maskValue(alert.destination)}
                            </span>
                          </div>
                        </div>
                      )}

                      <div className="flex flex-wrap items-center gap-2 pt-3 border-t border-soc-border">
                        {alert.connected ? (
                          <>
                            <Button
                              variant="secondary"
                              size="sm"
                              onClick={() => handleTest(alert.provider)}
                              loading={isTesting}
                            >
                              {!isTesting && <Bell className="h-4 w-4" strokeWidth={1.5} />}
                              <span>Test Alert</span>
                            </Button>
                            <Button
                              variant="danger"
                              size="sm"
                              onClick={() => setDisconnectTarget(alert.provider)}
                            >
                              <Unplug className="h-4 w-4" strokeWidth={1.5} />
                              <span>Disconnect</span>
                            </Button>
                          </>
                        ) : (
                          <Button
                            variant="primary"
                            size="sm"
                            onClick={() => setConnectModal(alert.provider)}
                          >
                            <Plug className="h-4 w-4" strokeWidth={1.5} />
                            <span>Configure Channel</span>
                          </Button>
                        )}
                      </div>
                    </div>
                  </Card>
                );
              })}
            </div>

            {/* Test alert notice */}
            <Card surface={2}>
              <div className="flex items-center gap-3">
                <Bell className="h-4 w-4 text-status-processing shrink-0" strokeWidth={1.5} />
                <p className="text-xs text-slate-400">
                  <span className="font-medium text-slate-100">Test only</span> — Test alerts are clearly marked and do not represent production security incidents. Credentials are kept in memory and never logged.
                </p>
              </div>
            </Card>
          </>
        )}

        {/* Connect Modal */}
        <Modal
          open={!!connectModal}
          onClose={() => {
            setConnectModal(null);
            setConnectForm({});
          }}
          title={`Configure ${connectModal ? PROVIDER_SHORT_LABELS[connectModal] ?? connectModal : ""}`}
          footer={
            <>
              <Button
                variant="ghost"
                size="sm"
                onClick={() => {
                  setConnectModal(null);
                  setConnectForm({});
                }}
              >
                Cancel
              </Button>
              <Button variant="primary" size="sm" onClick={handleConnect} loading={connecting}>
                Connect Channel
              </Button>
            </>
          }
        >
          <div className="space-y-4">
            <div className="flex items-center gap-2 text-xs text-slate-400 bg-soc-surface-2 border border-soc-border rounded-lg p-3">
              <Lock className="h-4 w-4 text-slate-300 shrink-0" strokeWidth={1.5} />
              <span>Tokens and keys are encrypted in transit and stored under tenant row-level security</span>
            </div>

            {connectModal === "telegram" && (
              <>
                <div>
                  <label htmlFor="telegram-bot-token" className="text-xs text-slate-300 font-medium block mb-1">
                    Bot Token
                  </label>
                  <input
                    id="telegram-bot-token"
                    type="password"
                    value={connectForm.bot_token ?? ""}
                    onChange={(e) => setConnectForm((p) => ({ ...p, bot_token: e.target.value }))}
                    placeholder="••••••••••••••••"
                    className="w-full bg-soc-surface-2 border border-soc-border-light rounded-lg px-3 py-2 text-sm text-slate-100 placeholder:text-slate-400 focus:outline-none focus:border-accent font-mono"
                  />
                </div>
                <div>
                  <label htmlFor="telegram-chat-id" className="text-xs text-slate-300 font-medium block mb-1">
                    Chat ID
                  </label>
                  <input
                    id="telegram-chat-id"
                    type="text"
                    value={connectForm.chat_id ?? ""}
                    onChange={(e) => setConnectForm((p) => ({ ...p, chat_id: e.target.value }))}
                    placeholder="123456789"
                    className="w-full bg-soc-surface-2 border border-soc-border-light rounded-lg px-3 py-2 text-sm text-slate-100 placeholder:text-slate-400 focus:outline-none focus:border-accent font-mono tabular-nums"
                  />
                </div>
              </>
            )}

            {connectModal === "whatsapp" && (
              <>
                <div>
                  <label htmlFor="whatsapp-phone-number" className="text-xs text-slate-300 font-medium block mb-1">
                    Phone Number (E.164)
                  </label>
                  <input
                    id="whatsapp-phone-number"
                    type="text"
                    value={connectForm.phone_number ?? ""}
                    onChange={(e) => setConnectForm((p) => ({ ...p, phone_number: e.target.value }))}
                    placeholder="+91XXXXXXXXXX"
                    className="w-full bg-soc-surface-2 border border-soc-border-light rounded-lg px-3 py-2 text-sm text-slate-100 placeholder:text-slate-400 focus:outline-none focus:border-accent font-mono tabular-nums"
                  />
                </div>
                <div>
                  <label htmlFor="whatsapp-api-key" className="text-xs text-slate-300 font-medium block mb-1">
                    CallMeBot API Key
                  </label>
                  <input
                    id="whatsapp-api-key"
                    type="password"
                    value={connectForm.api_key ?? ""}
                    onChange={(e) => setConnectForm((p) => ({ ...p, api_key: e.target.value }))}
                    placeholder="••••••••••••••••"
                    className="w-full bg-soc-surface-2 border border-soc-border-light rounded-lg px-3 py-2 text-sm text-slate-100 placeholder:text-slate-400 focus:outline-none focus:border-accent font-mono"
                  />
                </div>
              </>
            )}
          </div>
        </Modal>

        {/* Disconnect Dialog */}
        <ConfirmDialog
          open={!!disconnectTarget}
          onClose={() => setDisconnectTarget(null)}
          onConfirm={handleDisconnect}
          title={`Disconnect ${disconnectTarget ? PROVIDER_SHORT_LABELS[disconnectTarget] ?? disconnectTarget : ""}`}
          message="This will stop high/critical alerts from being dispatched to this channel. You can reconnect at any time."
          confirmLabel="Disconnect Channel"
          danger
        />
      </div>
    </div>
  );
}
