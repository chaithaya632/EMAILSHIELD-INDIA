// web/app/reports/page.tsx
"use client";

import { useEffect, useState, useCallback } from "react";
import { fetchReports, generateReport } from "@/lib/api";
import type { ReportSummary } from "@/lib/types/soc";
import { Card, CardHeader } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { SkeletonList } from "@/components/ui/Skeleton";
import { EmptyState, ErrorState } from "@/components/ui/States";
import { useToast } from "@/components/ui/Toast";
import { Header } from "@/components/Header";
import { formatDate } from "@/lib/constants";
import {
  FileText,
  Download,
  FileCheck,
  ShieldCheck,
  RefreshCw,
} from "lucide-react";

const REPORT_TYPES = ["PDF", "BSA", "NCRP", "JSON", "CSV"] as const;

export default function ReportsPage() {
  const [reports, setReports] = useState<ReportSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(false);
  const [generating, setGenerating] = useState<string | null>(null);
  const { show } = useToast();

  const load = useCallback(() => {
    setLoading(true);
    setError(false);
    fetchReports()
      .then(setReports)
      .catch(() => setError(true))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const handleGenerate = async (investigationId: string, type: string) => {
    const key = `${investigationId}-${type}`;
    setGenerating(key);
    try {
      const blob = await generateReport(investigationId, type);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      const lower = type.toLowerCase();
      a.download =
        lower === "ncrp"
          ? `${investigationId}-NCRP-Draft.txt`
          : lower === "bsa"
          ? `${investigationId}-BSA-Sec63.pdf`
          : lower === "csv"
          ? `${investigationId}_indicators.csv`
          : `${investigationId}.${lower}`;
      a.click();
      URL.revokeObjectURL(url);
      show("success", `${type} forensic report exported`);
    } catch (err: any) {
      show("error", err?.message || `Failed to export ${type} report`);
    } finally {
      setGenerating(null);
    }
  };

  // Group reports by investigation ID
  const grouped = reports.reduce<Record<string, ReportSummary[]>>((acc, r) => {
    if (!acc[r.investigation_id]) acc[r.investigation_id] = [];
    acc[r.investigation_id].push(r);
    return acc;
  }, {});

  return (
    <div className="flex flex-col flex-1 min-w-0">
      <Header
        title="Evidence & Reports"
        description="Evidence-preserving exports and Section 65B certified reports"
        actions={
          <Button variant="secondary" size="sm" onClick={load} disabled={loading}>
            <RefreshCw className="h-4 w-4" strokeWidth={1.5} />
            <span>Refresh</span>
          </Button>
        }
      />

      <div className="p-6 lg:p-8 max-w-[1440px] mx-auto w-full space-y-6 flex-1 animate-fade-in">
        {/* Certification Notice */}
        <Card surface={2}>
          <div className="flex items-center gap-3">
            <ShieldCheck className="h-4 w-4 text-status-connected shrink-0" strokeWidth={1.5} />
            <div>
              <p className="text-sm font-semibold text-slate-100">
                Section 65B Indian Evidence Act (BSA Section 63) Certified Exports
              </p>
              <p className="text-xs text-slate-400 mt-1">
                All generated reports preserve RFC822 forensic headers, cryptographic hash chains, and immutable SHA-256 digests
              </p>
            </div>
          </div>
        </Card>

        {loading ? (
          <SkeletonList items={6} />
        ) : error ? (
          <ErrorState type="unavailable" onRetry={load} />
        ) : Object.keys(grouped).length === 0 ? (
          <EmptyState
            icon={<FileText className="h-8 w-8 text-slate-400" strokeWidth={1.5} />}
            title="No reports generated yet"
            message="Forensic reports appear here once incident investigations are conducted"
          />
        ) : (
          <div className="space-y-4">
            {Object.entries(grouped).map(([invId, caseReports]) => (
              <Card key={invId} surface={2}>
                <CardHeader
                  title={invId}
                  subtitle={`${caseReports.length} ${caseReports.length === 1 ? "report format" : "report formats"} available`}
                />
                <div className="space-y-2">
                  {caseReports.map((report) => {
                    const isGenerating = generating === `${report.investigation_id}-${report.type}`;
                    return (
                      <div
                        key={report.id}
                        className="flex flex-wrap items-center justify-between gap-3 p-3 bg-soc-surface border border-soc-border rounded-lg hover:border-soc-border-light transition-colors"
                      >
                        <div className="flex items-center gap-3 min-w-0">
                          <FileText className="h-4 w-4 text-slate-400 shrink-0" strokeWidth={1.5} />
                          <div className="min-w-0">
                            <p className="text-sm font-medium text-slate-100">{report.type} Forensic Record</p>
                            <p className="text-xs text-slate-400 font-mono tabular-nums mt-1">
                              {formatDate(report.created)}
                            </p>
                          </div>
                        </div>
                        <div className="flex items-center gap-3">
                          <span className="text-xs text-status-connected flex items-center gap-1">
                            <FileCheck className="h-4 w-4" strokeWidth={1.5} /> Available
                          </span>
                          <Button
                            variant="secondary"
                            size="sm"
                            onClick={() => handleGenerate(report.investigation_id, report.type)}
                            loading={isGenerating}
                          >
                            {!isGenerating && <Download className="h-4 w-4" strokeWidth={1.5} />}
                            <span>Export</span>
                          </Button>
                        </div>
                      </div>
                    );
                  })}
                </div>

                {/* Generate New */}
                <div className="flex flex-wrap items-center gap-2 mt-3 pt-3 border-t border-soc-border">
                  <span className="text-xs text-slate-400">Export format:</span>
                  {REPORT_TYPES.map((type) => (
                    <Button
                      key={type}
                      variant="ghost"
                      size="sm"
                      onClick={() => handleGenerate(invId, type)}
                      loading={generating === `${invId}-${type}`}
                    >
                      {type}
                    </Button>
                  ))}
                </div>
              </Card>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
