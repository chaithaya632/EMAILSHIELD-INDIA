// web/app/dashboard/page.tsx
"use client";

import { useEffect, useState, useCallback } from "react";
import { useRouter } from "next/navigation";
import { fetchDashboard } from "@/lib/api";
import type { DashboardData } from "@/lib/types/soc";
import { Card, CardHeader } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { SeverityBadge } from "@/components/ui/Badge";
import { SkeletonKPI, SkeletonCard } from "@/components/ui/Skeleton";
import { EmptyState, ErrorState } from "@/components/ui/States";
import { Header } from "@/components/Header";
import { formatDate, formatRelative } from "@/lib/constants";
import {
  Briefcase,
  AlertTriangle,
  Eye,
  ShieldCheck,
  TrendingUp,
  Activity,
  ArrowRight,
  RefreshCw,
} from "lucide-react";

function formatAxisDate(dateStr: string): string {
  if (/^\d{4}-\d{2}-\d{2}$/.test(dateStr)) {
    const parsed = new Date(`${dateStr}T00:00:00Z`);
    if (!Number.isNaN(parsed.getTime())) {
      return parsed.toLocaleDateString("en-IN", {
        day: "2-digit",
        month: "short",
        timeZone: "UTC",
      });
    }
  }
  return dateStr;
}

function formatShare(count: number, total: number): string {
  if (total <= 0) return "0% of analyzed";
  return `${Math.round((count / total) * 100)}% of analyzed`;
}

export default function DashboardPage() {
  const router = useRouter();
  const [data, setData] = useState<DashboardData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(false);

  const load = useCallback((silent = false) => {
    if (!silent) {
      setLoading(true);
      setError(false);
    }
    fetchDashboard()
      .then((d) => setData(d))
      .catch(() => {
        if (!silent) setError(true);
      })
      .finally(() => {
        if (!silent) setLoading(false);
      });
  }, []);

  useEffect(() => {
    load(false);
    const interval = setInterval(() => load(true), 30000);
    return () => clearInterval(interval);
  }, [load]);

  const onNavigate = (page: string) => {
    router.push(page.startsWith("/") ? page : `/${page}`);
  };

  const timelinePoints = data ? data.threat_timeline.slice(-30) : [];
  const maxTimeline = Math.max(...timelinePoints.map((t) => t.count), 1);
  const distEntries = data ? Object.entries(data.threat_distribution) : [];
  const distTotal = distEntries.reduce((sum, [, count]) => sum + count, 0);

  const distBarColors: Record<string, string> = {
    critical: "bg-severity-critical/80",
    high: "bg-severity-high/80",
    suspicious: "bg-severity-suspicious/80",
    clean: "bg-severity-clean/80",
  };

  const distDotColors: Record<string, string> = {
    critical: "bg-severity-critical",
    high: "bg-severity-high",
    suspicious: "bg-severity-suspicious",
    clean: "bg-severity-clean",
  };

  const axisLabels = (() => {
    if (timelinePoints.length === 0) return [];
    if (timelinePoints.length === 1) return [formatAxisDate(timelinePoints[0].date)];
    if (timelinePoints.length === 2) {
      return [
        formatAxisDate(timelinePoints[0].date),
        formatAxisDate(timelinePoints[1].date),
      ];
    }
    const midIndex = Math.floor((timelinePoints.length - 1) / 2);
    return [
      formatAxisDate(timelinePoints[0].date),
      formatAxisDate(timelinePoints[midIndex].date),
      formatAxisDate(timelinePoints[timelinePoints.length - 1].date),
    ];
  })();

  return (
    <div className="flex flex-col flex-1 min-w-0">
      <Header
        title="Dashboard"
        description="Security operations overview and threat activity"
        actions={
          <Button variant="secondary" size="sm" onClick={() => load(false)}>
            <RefreshCw className="h-4 w-4 text-slate-300" strokeWidth={1.5} />
            <span>Refresh</span>
          </Button>
        }
      />

      <div className="p-6 lg:p-8 max-w-[1440px] mx-auto w-full space-y-6 flex-1 animate-fade-in">
        {loading ? (
          <div className="space-y-6">
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
              {Array.from({ length: 4 }).map((_, i) => (
                <SkeletonKPI key={i} />
              ))}
            </div>
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
              <div className="lg:col-span-2">
                <SkeletonCard lines={6} />
              </div>
              <SkeletonCard lines={6} />
            </div>
          </div>
        ) : error ? (
          <ErrorState type="unavailable" onRetry={() => load(false)} />
        ) : !data ? (
          <EmptyState
            title="No investigation data available"
            message="Data will appear here once investigations are conducted"
          />
        ) : (
          <>
            {/* KPI Row */}
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
              {[
                {
                  label: "Total emails analyzed",
                  value: data.total_cases,
                  subtitle:
                    data.investigation_queue.length > 0
                      ? `${data.investigation_queue.length} awaiting triage`
                      : "All cases triaged",
                  icon: Briefcase,
                  accentDot: false,
                },
                {
                  label: "High / Critical",
                  value: data.high_critical,
                  subtitle: formatShare(data.high_critical, data.total_cases),
                  icon: AlertTriangle,
                  accentDot: data.high_critical > 0,
                },
                {
                  label: "Suspicious",
                  value: data.suspicious,
                  subtitle: formatShare(data.suspicious, data.total_cases),
                  icon: Eye,
                  accentDot: false,
                },
                {
                  label: "Clean",
                  value: data.clean,
                  subtitle: formatShare(data.clean, data.total_cases),
                  icon: ShieldCheck,
                  accentDot: false,
                },
              ].map((kpi) => {
                const Icon = kpi.icon;
                return (
                  <Card key={kpi.label} surface={2} className="flex flex-col justify-between">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-medium text-slate-400">{kpi.label}</span>
                      <Icon className="h-4 w-4 text-slate-400 shrink-0" strokeWidth={1.5} />
                    </div>
                    <div className="mt-3">
                      <div className="flex items-center gap-2">
                        {kpi.accentDot && (
                          <span className="h-2 w-2 rounded-full bg-severity-critical shrink-0" />
                        )}
                        <p className="text-2xl lg:text-3xl font-semibold text-slate-100 tabular-nums leading-none">
                          {kpi.value.toLocaleString("en-IN")}
                        </p>
                      </div>
                      <p className="text-xs text-slate-400 tabular-nums mt-2">{kpi.subtitle}</p>
                    </div>
                  </Card>
                );
              })}
            </div>

            {/* Main Chart Row: Asymmetric Timeline (2/3) + Distribution (1/3) */}
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
              <Card surface={2} className="lg:col-span-2">
                <CardHeader
                  title="Threat Activity Timeline"
                  subtitle="Recent detections logged per day"
                  action={
                    timelinePoints.length > 0 ? (
                      <span className="text-xs font-mono text-slate-400 tabular-nums">
                        Peak {maxTimeline.toLocaleString("en-IN")}/day
                      </span>
                    ) : undefined
                  }
                />
                {timelinePoints.length > 0 ? (
                  <div>
                    <div className="flex gap-3">
                      {/* Y-axis scale */}
                      <div className="h-64 flex flex-col justify-between text-right text-xs font-mono text-slate-400 tabular-nums py-1 shrink-0 w-8">
                        <span>{maxTimeline}</span>
                        <span>{Math.round(maxTimeline / 2)}</span>
                        <span>0</span>
                      </div>

                      {/* Bars + muted horizontal reference grid */}
                      <div className="relative flex-1 h-64 border-b border-soc-border">
                        <div className="pointer-events-none absolute inset-x-0 top-0 border-t border-soc-border/40" />
                        <div className="pointer-events-none absolute inset-x-0 top-1/2 border-t border-soc-border/40" />

                        <div className="relative flex items-end gap-1 sm:gap-2 h-full px-1">
                          {timelinePoints.map((pt, i) => {
                            const heightPct =
                              pt.count > 0 ? Math.max((pt.count / maxTimeline) * 100, 4) : 0;
                            return (
                              <div
                                key={`${pt.date}-${i}`}
                                className="flex-1 h-full flex flex-col justify-end items-center group"
                              >
                                <div
                                  className={`w-full max-w-12 rounded-t transition-colors duration-150 ease-[cubic-bezier(0.22,1,0.36,1)] ${
                                    pt.count > 0
                                      ? "min-h-1 bg-accent/85 hover:bg-accent"
                                      : "h-1 bg-soc-surface-3"
                                  }`}
                                  style={pt.count > 0 ? { height: `${heightPct}%` } : undefined}
                                  title={`${pt.date}: ${pt.count} ${pt.count === 1 ? "threat" : "threats"}`}
                                />
                              </div>
                            );
                          })}
                        </div>
                      </div>
                    </div>

                    {/* Baseline X-axis labels */}
                    <div className="pl-11 mt-2 flex items-center justify-between text-xs font-mono text-slate-400 tabular-nums">
                      {axisLabels.map((label, idx) => (
                        <span key={`${label}-${idx}`}>{label}</span>
                      ))}
                    </div>
                  </div>
                ) : (
                  <div className="flex items-center justify-center gap-2 h-64 text-xs text-slate-400 border border-dashed border-soc-border rounded-lg">
                    <TrendingUp className="h-4 w-4 text-slate-400" strokeWidth={1.5} />
                    <span>No timeline data available</span>
                  </div>
                )}
              </Card>

              <Card surface={2} className="lg:col-span-1">
                <CardHeader title="Threat Distribution" subtitle="By severity classification" />
                <div className="space-y-4">
                  {distEntries.map(([sev, count]) => {
                    const pct = distTotal > 0 ? (count / distTotal) * 100 : 0;
                    const roundedPct = Math.round(pct);
                    return (
                      <div key={sev}>
                        <div className="flex items-center justify-between gap-2 text-xs mb-2">
                          <span className="inline-flex items-center gap-2 text-slate-300 capitalize font-medium">
                            <span
                              className={`h-2 w-2 rounded-full shrink-0 ${
                                distDotColors[sev] ?? "bg-slate-400"
                              }`}
                            />
                            <span>{sev.replace("_", " ")}</span>
                          </span>
                          <span className="inline-flex items-center gap-3 font-mono tabular-nums">
                            <span className="text-slate-100">{count.toLocaleString("en-IN")}</span>
                            <span className="text-slate-400 w-10 text-right">{roundedPct}%</span>
                          </span>
                        </div>
                        <div className="h-2 bg-soc-surface-3 rounded-full overflow-hidden">
                          <div
                            className={`h-full rounded-full transition-[width] duration-300 ease-[cubic-bezier(0.22,1,0.36,1)] ${
                              distBarColors[sev] ?? "bg-slate-400"
                            }`}
                            style={{ width: `${pct}%` }}
                          />
                        </div>
                      </div>
                    );
                  })}
                  {distEntries.length === 0 && (
                    <p className="text-xs text-slate-400 text-center py-8">
                      No threat data available
                    </p>
                  )}
                </div>
              </Card>
            </div>

            {/* Investigation Queue + Recent Cases */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <Card surface={2}>
                <CardHeader
                  title="Incident Triage Queue"
                  subtitle="Cases awaiting action"
                  action={
                    <button
                      type="button"
                      onClick={() => onNavigate("investigations")}
                      className="text-xs font-medium text-accent hover:text-accent-hover inline-flex items-center gap-1 transition-colors duration-150 ease-[cubic-bezier(0.22,1,0.36,1)]"
                    >
                      <span>View all</span>
                      <ArrowRight className="h-4 w-4" strokeWidth={1.5} />
                    </button>
                  }
                />
                {data.investigation_queue.length > 0 ? (
                  <div className="space-y-2">
                    {data.investigation_queue.slice(0, 5).map((item) => (
                      <button
                        key={item.id}
                        type="button"
                        onClick={() => onNavigate(`/investigations?id=${encodeURIComponent(item.id)}`)}
                        className="flex items-center justify-between gap-3 w-full p-3 text-left rounded-lg bg-soc-surface border border-soc-border hover:bg-soc-surface-3/40 hover:border-soc-border-light transition-[background-color,border-color] duration-150 ease-[cubic-bezier(0.22,1,0.36,1)]"
                      >
                        <div className="flex-1 min-w-0">
                          <p className="text-sm font-medium text-slate-100 truncate">
                            {item.subject}
                          </p>
                          <p className="text-xs font-mono text-slate-400 tabular-nums mt-1 truncate">
                            {item.id}
                          </p>
                        </div>
                        <div className="flex items-center gap-3 shrink-0">
                          <span className="text-xs font-mono text-slate-400 tabular-nums hidden sm:inline">
                            {formatRelative(item.created)}
                          </span>
                          <SeverityBadge severity={item.severity} />
                        </div>
                      </button>
                    ))}
                  </div>
                ) : (
                  <EmptyState
                    icon={<Activity className="h-8 w-8 text-slate-400" strokeWidth={1.5} />}
                    title="No cases in queue"
                  />
                )}
              </Card>

              <Card surface={2}>
                <CardHeader
                  title="Recent Cases"
                  subtitle="Latest investigation activity"
                  action={
                    <button
                      type="button"
                      onClick={() => onNavigate("investigations")}
                      className="text-xs font-medium text-accent hover:text-accent-hover inline-flex items-center gap-1 transition-colors duration-150 ease-[cubic-bezier(0.22,1,0.36,1)]"
                    >
                      <span>View all</span>
                      <ArrowRight className="h-4 w-4" strokeWidth={1.5} />
                    </button>
                  }
                />
                {data.recent_cases.length > 0 ? (
                  <div className="space-y-2">
                    {data.recent_cases.slice(0, 5).map((c) => (
                      <button
                        key={c.id}
                        type="button"
                        onClick={() => onNavigate(`/investigations?id=${encodeURIComponent(c.id)}`)}
                        className="flex items-center justify-between gap-3 w-full p-3 text-left rounded-lg bg-soc-surface border border-soc-border hover:bg-soc-surface-3/40 hover:border-soc-border-light transition-[background-color,border-color] duration-150 ease-[cubic-bezier(0.22,1,0.36,1)]"
                      >
                        <div className="flex-1 min-w-0">
                          <p className="text-sm font-medium text-slate-100 truncate">
                            {c.subject}
                          </p>
                          <p className="text-xs font-mono text-slate-400 tabular-nums mt-1 truncate">
                            {c.id} ·{" "}
                            <span className="capitalize">{c.status.replace("_", " ")}</span>
                          </p>
                        </div>
                        <div className="flex items-center gap-3 shrink-0">
                          <span className="text-xs font-mono text-slate-400 tabular-nums hidden sm:inline">
                            {formatDate(c.created)}
                          </span>
                          <SeverityBadge severity={c.severity} />
                        </div>
                      </button>
                    ))}
                  </div>
                ) : (
                  <EmptyState title="No recent cases" />
                )}
              </Card>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
