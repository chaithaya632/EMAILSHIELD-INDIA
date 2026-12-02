// web/app/live-mail/page.tsx
"use client";

import { useEffect, useState, useCallback, useRef } from "react";
import {
  fetchLiveMailFeed,
  fetchLiveMailEmail,
  disconnectMailbox,
  pollLiveMailNow,
} from "@/lib/api";
import type { EmailSummary, EmailDetail, LiveMailTelemetry } from "@/lib/types/soc";
import { Card } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { SeverityBadge, AnalysisStateBadge } from "@/components/ui/Badge";
import { SkeletonKPI, SkeletonList, SkeletonCard } from "@/components/ui/Skeleton";
import { ErrorState } from "@/components/ui/States";
import { Header } from "@/components/Header";
import { ConfirmDialog } from "@/components/ui/Modal";
import { ConnectMailboxModal } from "@/components/live-mail/ConnectMailboxModal";
import { ForensicReportView } from "@/components/forensics/ForensicReportView";
import { formatDate, formatRelative, FETCH_LIMITS } from "@/lib/constants";
import {
  Server,
  Mail,
  MailCheck,
  ShieldAlert,
  AlertOctagon,
  Copy,
  AlertTriangle,
  Hash,
  Clock,
  RefreshCw,
  Plus,
  Unplug,
  CheckCircle2,
  XCircle,
  X,
} from "lucide-react";

export default function LiveMailPage() {
  const [telemetry, setTelemetry] = useState<LiveMailTelemetry | null>(null);
  const [emails, setEmails] = useState<EmailSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(false);
  const [fetchLimit, setFetchLimit] = useState<number>(50);
  const [selectedUid, setSelectedUid] = useState<string | null>(null);
  const [selected, setSelected] = useState<EmailDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);

  // Modals & Action States
  const [connectModalOpen, setConnectModalOpen] = useState(false);
  const [disconnectDialogOpen, setDisconnectDialogOpen] = useState(false);
  const [disconnecting, setDisconnecting] = useState(false);
  const [pollingNow, setPollingNow] = useState(false);
  const [actionFeedback, setActionFeedback] = useState<{ type: "success" | "error"; message: string } | null>(null);

  const isFetchingRef = useRef(false);
  const isAutoPollingRef = useRef(false);
  const pollingNowRef = useRef(false);
  const lastRealPollRef = useRef<number>(0);
  const activeRequestUidRef = useRef<string | null>(null);
  const reportSectionRef = useRef<HTMLDivElement | null>(null);

  const sortNewestFirst = (list: EmailSummary[]): EmailSummary[] => {
    return [...list].sort((a, b) => {
      const timeA = Date.parse(a.date);
      const timeB = Date.parse(b.date);
      if (!isNaN(timeA) && !isNaN(timeB) && timeA !== timeB) return timeB - timeA;
      return (Number(b.uid) || 0) - (Number(a.uid) || 0);
    });
  };

  const load = useCallback(async (isInitial = false) => {
    if (isFetchingRef.current) return;
    isFetchingRef.current = true;
    if (isInitial) {
      setLoading(true);
      setError(false);
    }
    try {
      const feed = await fetchLiveMailFeed(fetchLimit);
      setTelemetry(feed.telemetry);
      setEmails(sortNewestFirst(feed.emails));

      // Auto-trigger real IMAP poll ONLY when mailbox is connected and >30s stale
      const now = Date.now();
      if (
        feed.telemetry.connected &&
        !isAutoPollingRef.current &&
        !pollingNowRef.current &&
        now - lastRealPollRef.current > 30000
      ) {
        isAutoPollingRef.current = true;
        lastRealPollRef.current = now;
        pollLiveMailNow()
          .catch(() => {
            // Silent: auto-poll failures do not disrupt UI
          })
          .finally(() => {
            isAutoPollingRef.current = false;
          });
      }
    } catch {
      if (isInitial) setError(true);
    } finally {
      if (isInitial) setLoading(false);
      isFetchingRef.current = false;
    }
  }, [fetchLimit]);

  const handlePollNow = async () => {
    pollingNowRef.current = true;
    setPollingNow(true);
    try {
      const pollRes = await pollLiveMailNow();
      lastRealPollRef.current = Date.now();
      const feed = await fetchLiveMailFeed(fetchLimit);
      setTelemetry(feed.telemetry);
      setEmails(sortNewestFirst(feed.emails));
      setActionFeedback({
        type: "success",
        message: pollRes?.message || "Live mail polled successfully. Mailbox telemetry synchronized.",
      });
    } catch (err: any) {
      setActionFeedback({
        type: "error",
        message: err?.message || "Failed to trigger live mail poll",
      });
    } finally {
      pollingNowRef.current = false;
      setPollingNow(false);
    }
  };

  useEffect(() => {
    load(true);
    const interval = setInterval(() => {
      load(false);
    }, 3000);
    return () => clearInterval(interval);
  }, [load]);

  const inspectEmail = async (uid: string) => {
    activeRequestUidRef.current = uid;
    setSelectedUid(uid);
    setDetailLoading(true);
    requestAnimationFrame(() => {
      reportSectionRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
    });
    try {
      const detail = await fetchLiveMailEmail(uid);
      if (activeRequestUidRef.current !== uid) return;
      setSelected(detail);
    } catch (err: any) {
      if (activeRequestUidRef.current !== uid) return;
      setSelected(null);
      setActionFeedback({
        type: "error",
        message: err?.message || `Failed to inspect Live Mail UID ${uid}`,
      });
    } finally {
      if (activeRequestUidRef.current === uid) {
        setDetailLoading(false);
      }
    }
  };

  const handleDisconnect = async () => {
    setDisconnecting(true);
    try {
      await disconnectMailbox();
      setDisconnectDialogOpen(false);
      setActionFeedback({
        type: "success",
        message: "Mailbox disconnected and monitoring stopped",
      });
      load();
    } catch (err: any) {
      setActionFeedback({
        type: "error",
        message: err?.message || "Failed to disconnect mailbox",
      });
    } finally {
      setDisconnecting(false);
    }
  };

  const isConnected = telemetry?.connected === true && telemetry?.state !== "NO_MAILBOX";
  const mailboxState = telemetry?.state || (isConnected ? "ACTIVE" : "NO_MAILBOX");

  const cards = [
    { label: "Emails Arrived", value: telemetry?.emails_arrived, icon: Mail },
    { label: "Emails Analysed", value: telemetry?.emails_analysed, icon: MailCheck },
    { label: "Threats Detected", value: telemetry?.threats_detected, icon: ShieldAlert },
    { label: "High / Critical", value: telemetry?.high_critical, icon: AlertOctagon },
    { label: "Duplicates", value: telemetry?.duplicates, icon: Copy },
    { label: "Processing Errors", value: telemetry?.processing_errors, icon: AlertTriangle },
    { label: "Last UID", value: telemetry?.last_uid, icon: Hash, mono: true },
    { label: "Last Poll", value: telemetry?.last_poll ? formatRelative(telemetry.last_poll) : "—", icon: Clock },
  ];

  return (
    <div className="flex flex-col flex-1 min-w-0">
      <Header
        title="Live Mail Analysis"
        description="Autonomous Gmail IMAP threat monitoring and real-time ingestion"
        actions={
          <div className="flex items-center gap-2">
            {!isConnected ? (
              <Button variant="primary" size="sm" onClick={() => setConnectModalOpen(true)}>
                <Plus className="h-4 w-4" strokeWidth={1.5} />
                <span>Connect Mailbox</span>
              </Button>
            ) : (
              <Button variant="secondary" size="sm" onClick={() => setConnectModalOpen(true)}>
                <RefreshCw className="h-4 w-4" strokeWidth={1.5} />
                <span>Reconfigure</span>
              </Button>
            )}
            <Button
              variant="secondary"
              size="sm"
              onClick={handlePollNow}
              disabled={pollingNow || !isConnected}
            >
              <RefreshCw
                className={`h-4 w-4 ${pollingNow ? "animate-spin" : ""}`}
                strokeWidth={1.5}
              />
              <span>{pollingNow ? "Polling" : "Poll Now"}</span>
            </Button>
          </div>
        }
      />

      <div className="p-6 lg:p-8 max-w-[1440px] mx-auto w-full space-y-6 flex-1 animate-fade-in">
        {/* Banner Feedback */}
        {actionFeedback && (
          <div
            className={`flex items-center justify-between p-3 rounded-lg text-xs border ${
              actionFeedback.type === "success"
                ? "bg-status-connected/10 border-status-connected/30 text-status-connected"
                : "bg-severity-critical-bg/40 border-severity-critical/30 text-red-300"
            }`}
          >
            <div className="flex items-center gap-2">
              {actionFeedback.type === "success" ? (
                <CheckCircle2 className="h-4 w-4 shrink-0" strokeWidth={1.5} />
              ) : (
                <XCircle className="h-4 w-4 shrink-0" strokeWidth={1.5} />
              )}
              <span>{actionFeedback.message}</span>
            </div>
            <button
              type="button"
              onClick={() => setActionFeedback(null)}
              className="text-slate-400 hover:text-slate-100 transition-colors duration-150"
            >
              Dismiss
            </button>
          </div>
        )}

        {loading ? (
          <div className="space-y-6">
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
              {Array.from({ length: 8 }).map((_, i) => (
                <SkeletonKPI key={i} />
              ))}
            </div>
            <SkeletonList items={8} />
          </div>
        ) : error ? (
          <ErrorState type="connection" onRetry={load} />
        ) : !isConnected ? (
          /* ========================================================= */
          /* NOT CONNECTED STATE (Strictly required when no mailbox linked) */
          /* ========================================================= */
          <div className="space-y-6">
            {/* Status Banner */}
            <Card surface={2}>
              <div className="flex items-center justify-between flex-wrap gap-4">
                <div className="flex items-center gap-3">
                  <div className="h-9 w-9 rounded-lg bg-severity-critical-bg/40 text-red-300 border border-severity-critical/30 flex items-center justify-center shrink-0">
                    <Unplug className="h-4 w-4" strokeWidth={1.5} />
                  </div>
                  <div>
                    <div className="flex items-center gap-2">
                      <p className="text-sm font-medium text-slate-100">Live Mail Analysis Status</p>
                      <span className="inline-flex items-center gap-2 px-2 py-1 rounded text-xs font-medium bg-severity-critical-bg/40 text-red-300 border border-severity-critical/30">
                        <span className="h-2 w-2 rounded-full bg-severity-critical" />
                        Not connected
                      </span>
                    </div>
                    <p className="text-xs text-slate-400 mt-1">
                      No mailbox is linked to this account
                    </p>
                  </div>
                </div>

                <Button variant="primary" size="sm" onClick={() => setConnectModalOpen(true)}>
                  <Plus className="h-4 w-4" strokeWidth={1.5} />
                  <span>Connect Mailbox</span>
                </Button>
              </div>
            </Card>

            {/* Empty State Box */}
            <Card surface={2} className="text-center py-12 px-6 border-dashed">
              <div className="max-w-md mx-auto space-y-4">
                <div className="h-12 w-12 rounded-full bg-soc-surface-3 text-accent flex items-center justify-center mx-auto border border-soc-border">
                  <Mail className="h-6 w-6" strokeWidth={1.5} />
                </div>
                <div>
                  <h3 className="text-base font-semibold text-slate-100">
                    No mailbox is linked to this account
                  </h3>
                  <p className="text-xs text-slate-400 mt-2 leading-relaxed">
                    Connect your Gmail mailbox with a dedicated 16-character Google App Password. EMAILSHIELD Sentinel will autonomously monitor incoming emails via secure TLS IMAP (imap.gmail.com:993) and run deep forensic risk analysis.
                  </p>
                </div>
                <div className="pt-2">
                  <Button variant="primary" size="md" onClick={() => setConnectModalOpen(true)}>
                    <Plus className="h-4 w-4" strokeWidth={1.5} />
                    <span>Connect Mailbox</span>
                  </Button>
                </div>
                <div className="pt-4 border-t border-soc-border/60 text-xs text-slate-400 flex items-center justify-center gap-4 flex-wrap">
                  <span>
                    Host: <span className="font-mono">imap.gmail.com:993</span>
                  </span>
                  <span>•</span>
                  <span>TLS Mandatory</span>
                  <span>•</span>
                  <span>Worker RSA-OAEP Encrypted</span>
                </div>
              </div>
            </Card>
          </div>
        ) : (
          /* ========================================================= */
          /* CONNECTED / ACTIVE STATE */
          /* ========================================================= */
          <>
            {/* Worker & Mailbox Status Banner */}
            <Card surface={2}>
              <div className="flex items-center justify-between flex-wrap gap-4">
                <div className="flex items-center gap-4">
                  <div className="h-9 w-9 rounded-lg bg-status-connected/10 text-status-connected border border-status-connected/20 flex items-center justify-center shrink-0">
                    <Server className="h-4 w-4" strokeWidth={1.5} />
                  </div>
                  <div>
                    <div className="flex items-center gap-2 flex-wrap">
                      <p className="text-sm font-medium text-slate-100">
                        {telemetry?.mailbox?.email_address
                          ? `Monitoring ${telemetry.mailbox.email_address}`
                          : "Live Mail Analysis Worker"}
                      </p>
                      {mailboxState === "ACTIVE" ? (
                        <span className="inline-flex items-center gap-2 px-2 py-1 rounded text-xs font-medium bg-status-connected/15 text-status-connected border border-status-connected/30">
                          <span className="h-2 w-2 rounded-full bg-status-connected animate-pulse" />
                          Active
                        </span>
                      ) : mailboxState === "WORKER_ERROR" ? (
                        <span className="inline-flex items-center gap-2 px-2 py-1 rounded text-xs font-medium bg-severity-critical-bg/40 text-red-300 border border-severity-critical/30">
                          <span className="h-2 w-2 rounded-full bg-severity-critical" />
                          Worker error
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-2 px-2 py-1 rounded text-xs font-medium bg-severity-suspicious-bg/40 text-amber-300 border border-severity-suspicious/30">
                          <span className="h-2 w-2 rounded-full bg-severity-suspicious" />
                          Connected (Standby)
                        </span>
                      )}
                    </div>
                    <p className="text-xs text-slate-400 mt-1">
                      Gmail IMAP (<span className="font-mono">imap.gmail.com:993</span>) · Autonomous polling daemon active
                    </p>
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  <Button variant="secondary" size="sm" onClick={() => setConnectModalOpen(true)}>
                    <RefreshCw className="h-4 w-4" strokeWidth={1.5} />
                    <span>Change Credentials</span>
                  </Button>
                  <Button variant="danger" size="sm" onClick={() => setDisconnectDialogOpen(true)}>
                    <Unplug className="h-4 w-4" strokeWidth={1.5} />
                    <span>Disconnect</span>
                  </Button>
                </div>
              </div>
            </Card>

            {/* Telemetry Cards */}
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
              {cards.map((card) => {
                const Icon = card.icon;
                const val = card.value ?? 0;
                return (
                  <Card key={card.label} surface={2}>
                    <div className="flex items-center justify-between gap-3">
                      <div className="min-w-0">
                        <p className="text-xs text-slate-400 font-medium">{card.label}</p>
                        <p
                          className={`text-2xl font-semibold text-slate-100 mt-1 tabular-nums truncate ${
                            card.mono ? "font-mono" : ""
                          }`}
                        >
                          {typeof val === "number" ? val.toLocaleString("en-IN") : val}
                        </p>
                      </div>
                      <div className="h-8 w-8 rounded-lg bg-soc-surface-3 text-slate-400 flex items-center justify-center shrink-0">
                        <Icon className="h-4 w-4" strokeWidth={1.5} />
                      </div>
                    </div>
                  </Card>
                );
              })}
            </div>

            {/* Email List */}
            <Card surface={2} noPadding>
              <div className="p-4 border-b border-soc-border">
                <div className="flex items-center justify-between flex-wrap gap-3">
                  <div>
                    <h3 className="text-sm font-medium text-slate-100">Live Mail Email Stream</h3>
                    <p className="text-xs text-slate-400 mt-1 tabular-nums">
                      Newest first · {emails.length} emails loaded · Click any email to view full forensic report
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="text-xs text-slate-400 font-medium">Limit</span>
                    {FETCH_LIMITS.map((limit) => (
                      <button
                        type="button"
                        key={limit}
                        onClick={() => setFetchLimit(limit)}
                        className={`text-xs font-medium tabular-nums px-3 py-1 rounded-md border transition-colors duration-150 ${
                          fetchLimit === limit
                            ? "bg-accent/15 text-accent border-accent/40"
                            : "bg-soc-surface-2 text-slate-400 border-soc-border-light hover:text-slate-100"
                        }`}
                      >
                        {limit}
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              <div className="max-h-[512px] overflow-y-auto scrollbar-thin">
                {emails.length === 0 ? (
                  <div className="py-12 text-center px-4">
                    <Mail className="h-8 w-8 text-slate-400 mx-auto mb-2" strokeWidth={1.5} />
                    <p className="text-sm font-medium text-slate-300">No emails ingested yet</p>
                    <p className="text-xs text-slate-400 mt-1">
                      Sentinel worker daemon is active and waiting for new emails in your Gmail INBOX
                    </p>
                  </div>
                ) : (
                  <table className="w-full">
                    <thead className="sticky top-0 bg-soc-surface-2 z-10">
                      <tr className="text-left text-xs text-slate-400 border-b border-soc-border">
                        <th className="px-3 py-2 font-medium">Risk</th>
                        <th className="px-3 py-2 font-medium">Sender</th>
                        <th className="px-3 py-2 font-medium hidden md:table-cell">Subject</th>
                        <th className="px-3 py-2 font-medium hidden lg:table-cell">Date</th>
                        <th className="px-3 py-2 font-medium hidden lg:table-cell">UID</th>
                        <th className="px-3 py-2 font-medium">Status</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-soc-border">
                      {emails.map((email) => {
                        const isSelected = selectedUid === email.uid;
                        return (
                          <tr
                            key={email.uid}
                            role="button"
                            tabIndex={0}
                            aria-pressed={isSelected}
                            onClick={() => inspectEmail(email.uid)}
                            onKeyDown={(e) => {
                              if (e.key === "Enter" || e.key === " ") {
                                e.preventDefault();
                                inspectEmail(email.uid);
                              }
                            }}
                            className={`transition-colors duration-150 cursor-pointer text-sm ${
                              isSelected
                                ? "bg-soc-surface-2 border-l-2 border-l-accent"
                                : "hover:bg-soc-surface-2"
                            }`}
                          >
                            <td className="px-3 py-2">
                              <SeverityBadge severity={email.risk_status} />
                            </td>
                            <td className="px-3 py-2 text-slate-100 truncate max-w-[200px] font-mono text-xs">
                              {email.sender}
                            </td>
                            <td className="px-3 py-2 text-slate-300 truncate max-w-[250px] hidden md:table-cell">
                              {email.subject}
                            </td>
                            <td className="px-3 py-2 text-xs text-slate-400 tabular-nums hidden lg:table-cell whitespace-nowrap">
                              {formatDate(email.date)}
                            </td>
                            <td className="px-3 py-2 text-xs text-slate-400 font-mono tabular-nums hidden lg:table-cell">
                              {email.uid}
                            </td>
                            <td className="px-3 py-2">
                              <AnalysisStateBadge state={email.analysis_state} />
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                )}
              </div>
            </Card>

            {/* Full Forensic Analysis Result (Matches Analyze Mail) */}
            {(detailLoading || selected) && (
              <div ref={reportSectionRef} className="space-y-4">
                <div className="flex items-center justify-between border-b border-soc-border pb-3 flex-wrap gap-2">
                  <div>
                    <h3 className="text-sm font-medium text-slate-100">
                      Analyzed Email Result
                    </h3>
                    <p className="text-xs text-slate-400 mt-1 tabular-nums">
                      {selected
                        ? `Complete 11-layer forensic report · UID ${selected.uid}`
                        : `Loading full forensic report for UID ${selectedUid ?? "selected"}`}
                    </p>
                  </div>
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => {
                      activeRequestUidRef.current = null;
                      setSelected(null);
                      setSelectedUid(null);
                      setDetailLoading(false);
                    }}
                  >
                    <X className="h-4 w-4" strokeWidth={1.5} />
                    <span>Close Result</span>
                  </Button>
                </div>

                {detailLoading ? (
                  <SkeletonCard lines={10} />
                ) : selected ? (
                  <ForensicReportView result={selected} />
                ) : null}
              </div>
            )}
          </>
        )}
      </div>

      {/* Connect Mailbox Modal */}
      <ConnectMailboxModal
        open={connectModalOpen}
        onClose={() => setConnectModalOpen(false)}
        onSuccess={() => {
          setActionFeedback({
            type: "success",
            message: "Gmail mailbox connected successfully. Live Mail monitoring active.",
          });
          load();
        }}
      />

      {/* Disconnect Mailbox Confirmation */}
      <ConfirmDialog
        open={disconnectDialogOpen}
        onClose={() => setDisconnectDialogOpen(false)}
        onConfirm={handleDisconnect}
        title="Disconnect Mailbox"
        message="Are you sure you want to disconnect this mailbox? Sentinel Live Mail monitoring will be immediately halted until you reconnect."
        confirmLabel="Disconnect Mailbox"
        danger
        loading={disconnecting}
      />
    </div>
  );
}
