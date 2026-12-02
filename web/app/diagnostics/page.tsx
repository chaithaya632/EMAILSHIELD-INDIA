// web/app/diagnostics/page.tsx
"use client";

import { useEffect, useState, useCallback } from "react";
import { fetchDiagnostics } from "@/lib/api";
import type { DiagnosticsData } from "@/lib/types/soc";
import { Card } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { StatusBadge } from "@/components/ui/Badge";
import { SkeletonCard } from "@/components/ui/Skeleton";
import { ErrorState } from "@/components/ui/States";
import { Header } from "@/components/Header";
import { formatRelative } from "@/lib/constants";
import {
  ChevronDown,
  Server,
  Clock,
  Hash,
  Heart,
  Database,
  Shield,
  RefreshCw,
} from "lucide-react";

const HEALTH_META: Record<
  DiagnosticsData["api_health"],
  { label: string; textClass: string; dotClass: string }
> = {
  healthy: { label: "Healthy", textClass: "text-status-connected", dotClass: "bg-status-connected" },
  degraded: { label: "Degraded", textClass: "text-status-processing", dotClass: "bg-status-processing" },
  down: { label: "Down", textClass: "text-status-error", dotClass: "bg-status-error" },
};

const AUTH_META: Record<
  DiagnosticsData["auth_status"],
  { label: string; textClass: string; dotClass: string }
> = {
  authenticated: { label: "Authenticated", textClass: "text-status-connected", dotClass: "bg-status-connected" },
  unauthenticated: { label: "Unauthenticated", textClass: "text-status-error", dotClass: "bg-status-error" },
  expired: { label: "Expired", textClass: "text-status-processing", dotClass: "bg-status-processing" },
};

function DiagnosticBadge({
  label,
  textClass,
  dotClass,
}: {
  label: string;
  textClass: string;
  dotClass: string;
}) {
  return (
    <span
      className={`inline-flex items-center gap-2 rounded-md border border-soc-border-light bg-soc-surface-2 px-2 py-1 text-xs font-medium ${textClass}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${dotClass}`} />
      {label}
    </span>
  );
}

export default function DiagnosticsPage() {
  const [data, setData] = useState<DiagnosticsData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(false);
  const [expanded, setExpanded] = useState(true);

  const load = useCallback(() => {
    setLoading(true);
    setError(false);
    fetchDiagnostics()
      .then(setData)
      .catch(() => setError(true))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const items = data
    ? [
        {
          label: "Live Mail Worker Status",
          value: <StatusBadge status={data.worker_status} />,
          icon: Server,
        },
        {
          label: "Last IMAP Checkpoint Poll",
          value: (
            <span className="text-xs font-mono tabular-nums text-slate-300">
              {data.last_poll ? formatRelative(data.last_poll) : "—"}
            </span>
          ),
          icon: Clock,
        },
        {
          label: "Authoritative Last UID",
          value: (
            <span className="text-xs font-mono tabular-nums text-slate-300">
              UID #{data.last_uid}
            </span>
          ),
          icon: Hash,
        },
        {
          label: "Next.js API Gateway Health",
          value: <DiagnosticBadge {...(HEALTH_META[data.api_health] ?? HEALTH_META.degraded)} />,
          icon: Heart,
        },
        {
          label: "PostgreSQL & RLS Auth Engine",
          value: <DiagnosticBadge {...(HEALTH_META[data.supabase_health] ?? HEALTH_META.degraded)} />,
          icon: Database,
        },
        {
          label: "Caller Session Auth Status",
          value: <DiagnosticBadge {...(AUTH_META[data.auth_status] ?? AUTH_META.unauthenticated)} />,
          icon: Shield,
        },
      ]
    : [];

  return (
    <div className="flex flex-col flex-1 min-w-0">
      <Header
        title="Diagnostics"
        description="Operational health matrix and system diagnostics"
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
        ) : error || !data ? (
          <ErrorState type="unavailable" onRetry={load} />
        ) : (
          <>
            <Card surface={2}>
              <button
                type="button"
                onClick={() => setExpanded((prev) => !prev)}
                className="flex items-center justify-between gap-4 w-full text-left"
                aria-expanded={expanded}
              >
                <div className="flex items-center gap-3">
                  <div className="p-2 rounded-lg bg-soc-surface-3">
                    <Server className="h-4 w-4 text-slate-300" strokeWidth={1.5} />
                  </div>
                  <div>
                    <p className="text-sm font-semibold text-slate-100">System Diagnostics Matrix</p>
                    <p className="text-xs text-slate-400 mt-1">
                      Autonomous service health and connectivity
                    </p>
                  </div>
                </div>
                <ChevronDown
                  className={`h-4 w-4 text-slate-400 transition-transform duration-150 shrink-0 ${
                    expanded ? "rotate-180" : ""
                  }`}
                  strokeWidth={1.5}
                />
              </button>

              {expanded && (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 mt-4 pt-4 border-t border-soc-border">
                  {items.map((item) => {
                    const Icon = item.icon;
                    return (
                      <div
                        key={item.label}
                        className="flex items-center justify-between gap-4 p-3 bg-soc-surface border border-soc-border rounded-lg"
                      >
                        <div className="flex items-center gap-3 min-w-0">
                          <Icon className="h-4 w-4 text-slate-400 shrink-0" strokeWidth={1.5} />
                          <span className="text-xs text-slate-300 truncate">{item.label}</span>
                        </div>
                        <div className="shrink-0">{item.value}</div>
                      </div>
                    );
                  })}
                </div>
              )}
            </Card>

            <Card surface={2}>
              <div className="flex items-center gap-2 text-xs text-slate-400">
                <Shield className="h-4 w-4 text-slate-400 shrink-0" strokeWidth={1.5} />
                <span>
                  Authoritative diagnostic telemetry derived under active caller credentials without administrative elevation
                </span>
              </div>
            </Card>
          </>
        )}
      </div>
    </div>
  );
}
