// web/app/settings/page.tsx
"use client";

import { useEffect, useState, useCallback } from "react";
import { fetchSettings, updateSettings, disconnectMailbox } from "@/lib/api";
import type { SettingsData } from "@/lib/types/soc";
import { Card, CardHeader } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { SkeletonCard } from "@/components/ui/Skeleton";
import { ErrorState } from "@/components/ui/States";
import { Header } from "@/components/Header";
import { ConnectMailboxModal } from "@/components/live-mail/ConnectMailboxModal";
import { ConfirmDialog } from "@/components/ui/Modal";
import { useToast } from "@/components/ui/Toast";
import { maskValue } from "@/lib/constants";
import {
  User,
  Mail,
  Server,
  Lock,
  Shield,
  CheckCircle2,
  XCircle,
  RefreshCw,
  Plus,
  Unplug,
} from "lucide-react";

export default function SettingsPage() {
  const [data, setData] = useState<SettingsData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(false);
  const [saving, setSaving] = useState(false);

  // Mailbox Modals
  const [connectModalOpen, setConnectModalOpen] = useState(false);
  const [disconnectConfirmOpen, setDisconnectConfirmOpen] = useState(false);
  const [disconnecting, setDisconnecting] = useState(false);
  const { show } = useToast();

  const load = useCallback(() => {
    setLoading(true);
    setError(false);
    fetchSettings()
      .then(setData)
      .catch(() => setError(true))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const toggleWorker = async () => {
    if (!data) return;
    setSaving(true);
    const nextState = !data.live_mail.worker_enabled;
    try {
      await updateSettings("live_mail", { worker_enabled: nextState });
      setData((prev) =>
        prev
          ? {
              ...prev,
              live_mail: { ...prev.live_mail, worker_enabled: nextState },
            }
          : null
      );
      show("success", `Worker desired state set to ${nextState ? "Running" : "Stopped"}`);
    } catch (err: any) {
      show("error", err?.message || "Failed to update worker state");
    } finally {
      setSaving(false);
    }
  };

  const handleIntervalChange = async (seconds: number) => {
    if (!data) return;
    setSaving(true);
    try {
      await updateSettings("live_mail", { poll_interval_seconds: seconds });
      setData((prev) =>
        prev ? { ...prev, live_mail: { ...prev.live_mail, fetch_limit: seconds } } : null
      );
      show("success", `Polling interval updated to ${seconds}s`);
    } catch (err: any) {
      show("error", err?.message || "Failed to update polling interval");
    } finally {
      setSaving(false);
    }
  };

  const handleDisconnect = async () => {
    setDisconnecting(true);
    try {
      await disconnectMailbox();
      setDisconnectConfirmOpen(false);
      show("success", "Mailbox disconnected");
      load();
    } catch (err: any) {
      show("error", err?.message || "Failed to disconnect mailbox");
    } finally {
      setDisconnecting(false);
    }
  };

  return (
    <div className="flex flex-col flex-1 min-w-0">
      <Header
        title="Settings"
        description="Mailbox monitoring, alerting channels, and platform security posture"
        actions={
          <Button variant="secondary" size="sm" onClick={load} disabled={loading}>
            <RefreshCw className="h-4 w-4" strokeWidth={1.5} />
            <span>Refresh</span>
          </Button>
        }
      />

      <div className="p-6 lg:p-8 max-w-[1440px] mx-auto w-full space-y-6 flex-1 animate-fade-in">
        {loading ? (
          <SkeletonCard lines={8} />
        ) : error || !data ? (
          <ErrorState type="unavailable" onRetry={load} />
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* User Profile */}
            <Card surface={2}>
              <CardHeader title="Operator Profile" subtitle="Authenticated SOC investigator" />
              <div className="space-y-3">
                <div className="flex items-center justify-between gap-4 p-3 bg-soc-surface border border-soc-border rounded-lg">
                  <div className="flex items-center gap-3">
                    <User className="h-4 w-4 text-slate-400 shrink-0" strokeWidth={1.5} />
                    <span className="text-sm text-slate-100">Name</span>
                  </div>
                  <span className="text-xs text-slate-300 font-mono">{data.profile.name}</span>
                </div>
                <div className="flex items-center justify-between gap-4 p-3 bg-soc-surface border border-soc-border rounded-lg">
                  <div className="flex items-center gap-3">
                    <Mail className="h-4 w-4 text-slate-400 shrink-0" strokeWidth={1.5} />
                    <span className="text-sm text-slate-100">Email</span>
                  </div>
                  <span className="text-xs text-slate-300 font-mono">{data.profile.email}</span>
                </div>
                <div className="flex items-center justify-between gap-4 p-3 bg-soc-surface border border-soc-border rounded-lg">
                  <div className="flex items-center gap-3">
                    <Shield className="h-4 w-4 text-slate-400 shrink-0" strokeWidth={1.5} />
                    <span className="text-sm text-slate-100">Role</span>
                  </div>
                  <span className="text-xs text-slate-300 font-mono">{data.profile.role}</span>
                </div>
              </div>
            </Card>

            {/* Live Mail Configuration */}
            <Card surface={2}>
              <CardHeader title="Live Mail Configuration" subtitle="Mailbox monitoring settings" />
              <div className="space-y-3">
                <div className="flex items-center justify-between p-3 bg-soc-surface border border-soc-border rounded-lg flex-wrap gap-2">
                  <div className="flex items-center gap-3">
                    <Mail className="h-4 w-4 text-slate-400 shrink-0" strokeWidth={1.5} />
                    <span className="text-sm text-slate-100">Mailbox</span>
                  </div>
                  <div className="flex items-center gap-2 flex-wrap">
                    {data.live_mail.mailbox_configured ? (
                      <>
                        <span className="text-xs text-slate-300 font-mono">
                          {maskValue(data.live_mail.mailbox_address ?? "")}
                        </span>
                        <CheckCircle2 className="h-4 w-4 text-status-connected shrink-0" strokeWidth={1.5} />
                        <Button
                          variant="secondary"
                          size="sm"
                          onClick={() => setConnectModalOpen(true)}
                        >
                          Change
                        </Button>
                        <Button
                          variant="danger"
                          size="sm"
                          aria-label="Disconnect mailbox"
                          onClick={() => setDisconnectConfirmOpen(true)}
                        >
                          <Unplug className="h-4 w-4" strokeWidth={1.5} />
                        </Button>
                      </>
                    ) : (
                      <>
                        <span className="text-xs text-slate-400">Not configured</span>
                        <XCircle className="h-4 w-4 text-status-error shrink-0" strokeWidth={1.5} />
                        <Button
                          variant="primary"
                          size="sm"
                          onClick={() => setConnectModalOpen(true)}
                        >
                          <Plus className="h-4 w-4" strokeWidth={1.5} />
                          <span>Connect</span>
                        </Button>
                      </>
                    )}
                  </div>
                </div>

                <div className="flex items-center justify-between gap-4 p-3 bg-soc-surface border border-soc-border rounded-lg">
                  <div className="flex items-center gap-3">
                    <Server className="h-4 w-4 text-slate-400 shrink-0" strokeWidth={1.5} />
                    <span className="text-sm text-slate-100">Worker Daemon</span>
                  </div>
                  <Button
                    variant={data.live_mail.worker_enabled ? "success" : "secondary"}
                    size="sm"
                    onClick={toggleWorker}
                    disabled={saving}
                    aria-pressed={data.live_mail.worker_enabled}
                  >
                    {data.live_mail.worker_enabled ? "Running" : "Stopped"}
                  </Button>
                </div>

                <div className="flex items-center justify-between gap-4 p-3 bg-soc-surface border border-soc-border rounded-lg">
                  <div>
                    <span className="text-sm text-slate-100 block">Poll Interval & Checkpoint</span>
                    <span className="text-xs text-slate-400 font-mono tabular-nums mt-1 block">
                      Last UID #{data.live_mail.last_checkpoint}
                    </span>
                  </div>
                  <select
                    aria-label="Worker poll interval"
                    value={data.live_mail.fetch_limit}
                    disabled={saving}
                    onChange={(e) => handleIntervalChange(Number(e.target.value))}
                    className="bg-soc-surface-2 border border-soc-border-light rounded-lg px-3 py-2 text-xs font-mono tabular-nums text-slate-100 focus:outline-none focus:border-accent disabled:opacity-50"
                  >
                    {[30, 60, 120, 300, 600].map((s) => (
                      <option key={s} value={s}>
                        {s}s
                      </option>
                    ))}
                  </select>
                </div>
              </div>
            </Card>

            {/* Security Posture */}
            <Card surface={2} className="lg:col-span-2">
              <CardHeader title="Security Architecture & RLS Posture" subtitle="Platform security guarantees" />
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <div className="flex items-center justify-between gap-4 p-3 bg-soc-surface border border-soc-border rounded-lg">
                  <div className="flex items-center gap-3">
                    <Shield className="h-4 w-4 text-status-connected shrink-0" strokeWidth={1.5} />
                    <span className="text-xs text-slate-100">Row Level Security</span>
                  </div>
                  <span className="text-xs text-status-connected font-medium">Enforced</span>
                </div>
                <div className="flex items-center justify-between gap-4 p-3 bg-soc-surface border border-soc-border rounded-lg">
                  <div className="flex items-center gap-3">
                    <Lock className="h-4 w-4 text-status-connected shrink-0" strokeWidth={1.5} />
                    <span className="text-xs text-slate-100">Credential Vault</span>
                  </div>
                  <span className="text-xs text-status-connected font-medium">Active</span>
                </div>
                <div className="flex items-center justify-between gap-4 p-3 bg-soc-surface border border-soc-border rounded-lg">
                  <div className="flex items-center gap-3">
                    <Shield className="h-4 w-4 text-status-connected shrink-0" strokeWidth={1.5} />
                    <span className="text-xs text-slate-100">Tenant Isolation</span>
                  </div>
                  <span className="text-xs text-status-connected font-medium">Strict</span>
                </div>
              </div>
              <p className="text-xs text-slate-400 flex items-center gap-2 mt-4">
                <Lock className="h-4 w-4 text-slate-400 shrink-0" strokeWidth={1.5} />
                <span>Admin keys, master secrets, and session tokens stay outside browser state and Worker DB reads</span>
              </p>
            </Card>
          </div>
        )}
      </div>

      {/* Connect Mailbox Modal */}
      <ConnectMailboxModal
        open={connectModalOpen}
        onClose={() => setConnectModalOpen(false)}
        onSuccess={load}
      />

      {/* Disconnect Mailbox Confirmation */}
      <ConfirmDialog
        open={disconnectConfirmOpen}
        onClose={() => setDisconnectConfirmOpen(false)}
        onConfirm={handleDisconnect}
        title="Disconnect Mailbox"
        message="Are you sure you want to disconnect this mailbox? Live Mail monitoring will be immediately halted."
        confirmLabel="Disconnect Mailbox"
        danger
        loading={disconnecting}
      />
    </div>
  );
}
