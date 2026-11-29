// web/app/analyze/page.tsx
"use client";

import { useState, useCallback, useEffect } from "react";
import {
  analyzeEmail,
  analyzeRawEmailText,
  analyzeSample,
  fetchLiveMail,
  fetchLiveMailEmail,
} from "@/lib/api";
import type { EmailDetail, EmailSummary } from "@/lib/types/soc";
import { Card, CardHeader } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { SeverityBadge, AnalysisStateBadge } from "@/components/ui/Badge";
import { SearchBar } from "@/components/ui/SearchBar";
import { SkeletonList, SkeletonCard } from "@/components/ui/Skeleton";
import { EmptyState, ErrorState } from "@/components/ui/States";
import { useToast } from "@/components/ui/Toast";
import { Header } from "@/components/Header";
import { ForensicReportView } from "@/components/forensics/ForensicReportView";
import { formatDate } from "@/lib/constants";
import {
  Upload,
  Radio,
  Mail,
  Search as SearchIcon,
  RotateCcw,
  Zap,
  ChevronRight,
  Terminal,
} from "lucide-react";

type SourceMode = "upload" | "live";

const SAMPLE_SCENARIOS = [
  {
    id: "paypal",
    title: "PayPal Phishing",
    subtitle: "Auth Spoof & Unaligned Domain Bypass",
    badge: "Phishing",
    severity: "critical" as const,
    description: "Spoofed header-from identity mimicking PayPal with unaligned SPF/DKIM bounce relay.",
  },
  {
    id: "upi",
    title: "Indian Electricity UPI Extortion",
    subtitle: "Fake Bill Disconnection & VPA Lure",
    badge: "Extortion",
    severity: "critical" as const,
    description: "Urgent power disconnection notice directing victim to fraudulent UPI VPAs and NEFT IFSC.",
  },
  {
    id: "quishing",
    title: "Quishing QR Attack",
    subtitle: "Weaponized Invoice QR Code",
    badge: "Quishing",
    severity: "high" as const,
    description: "Embedded KYC invoice QR barcode resolving to credential harvesting phishing endpoint.",
  },
  {
    id: "malware",
    title: "Weaponized Malware Lure",
    subtitle: "Suspicious Double-Extension Payload",
    badge: "Malware",
    severity: "high" as const,
    description: "Payment remittance lure carrying weaponized executable disguised as a billing document.",
  },
  {
    id: "clean",
    title: "Legitimate Bank Statement",
    subtitle: "Cryptographically Verified Clean",
    badge: "Clean",
    severity: "clean" as const,
    description: "Monthly account notification with valid SPF, DKIM alignment, and authentic mail routes.",
  },
];

export default function AnalyzeEmailPage() {
  const [source, setSource] = useState<SourceMode>("upload");
  const [analyzing, setAnalyzing] = useState(false);
  const [analysisResult, setAnalysisResult] = useState<EmailDetail | null>(null);

  // Paste raw RFC822 input state
  const [showPasteBox, setShowPasteBox] = useState(false);
  const [rawEmailText, setRawEmailText] = useState("");

  // Live mail state
  const [emails, setEmails] = useState<EmailSummary[]>([]);
  const [loadingEmails, setLoadingEmails] = useState(false);
  const [emailError, setEmailError] = useState(false);
  const [fetchLimit, setFetchLimit] = useState<number>(50);
  const [selectedEmail, setSelectedEmail] = useState<EmailSummary | null>(null);
  const [selectedActionLoading, setSelectedActionLoading] = useState(false);
  const [search, setSearch] = useState("");

  const { show } = useToast();

  const loadEmails = useCallback(() => {
    setLoadingEmails(true);
    setEmailError(false);
    fetchLiveMail(fetchLimit)
      .then((list) => {
        // Enforce strict reverse chronological order (newest first)
        const sorted = [...list].sort((a, b) => {
          const timeA = Date.parse(a.date);
          const timeB = Date.parse(b.date);
          if (!isNaN(timeA) && !isNaN(timeB) && timeA !== timeB) return timeB - timeA;
          return (Number(b.uid) || 0) - (Number(a.uid) || 0);
        });
        setEmails(sorted);
      })
      .catch(() => setEmailError(true))
      .finally(() => setLoadingEmails(false));
  }, [fetchLimit]);

  useEffect(() => {
    if (source === "live") loadEmails();
  }, [source, loadEmails]);

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const input = e.target;
    const file = input.files?.[0];
    if (!file) return;

    if (file.size > 10 * 1024 * 1024) {
      show("error", "File exceeds 10MB maximum limit.");
      input.value = "";
      return;
    }

    setAnalyzing(true);
    setAnalysisResult(null);

    try {
      const result = await analyzeEmail(file);
      setAnalysisResult(result);
      show("success", "Full forensic analysis completed successfully.");
    } catch (err: any) {
      show("error", err?.message || "Failed to analyze email. Ensure it is a valid .eml file.");
    } finally {
      input.value = "";
      setAnalyzing(false);
    }
  };

  const handleRawPasteAnalyze = async () => {
    if (!rawEmailText.trim()) return;
    setAnalyzing(true);
    setAnalysisResult(null);
    try {
      const result = await analyzeRawEmailText(rawEmailText.trim());
      setAnalysisResult(result);
      setShowPasteBox(false);
      show("success", "Raw RFC822 email analyzed successfully.");
    } catch (err: any) {
      show("error", err?.message || "Failed to analyze pasted email text.");
    } finally {
      setAnalyzing(false);
    }
  };

  const handleSampleLoad = async (sampleId: string) => {
    setAnalyzing(true);
    setAnalysisResult(null);
    try {
      const result = await analyzeSample(sampleId);
      setAnalysisResult(result);
      show("success", `Loaded and analyzed scenario: ${sampleId.toUpperCase()}`);
    } catch {
      show("error", `Failed to analyze sample scenario: ${sampleId}`);
    } finally {
      setAnalyzing(false);
    }
  };

  const inspectSelectedEmail = async () => {
    if (!selectedEmail) return;
    setSelectedActionLoading(true);
    try {
      const detail = await fetchLiveMailEmail(selectedEmail.uid);
      setAnalysisResult(detail);
      setSource("upload");
      show("success", `Loaded complete forensic analysis for UID ${selectedEmail.uid}`);
    } catch {
      show("error", "Failed to load live email forensic details.");
    } finally {
      setSelectedActionLoading(false);
    }
  };

  const filteredEmails = emails.filter((e) => {
    if (!search.trim()) return true;
    const q = search.toLowerCase();
    return e.sender.toLowerCase().includes(q) || e.subject.toLowerCase().includes(q);
  });

  return (
    <div className="flex flex-col flex-1 min-w-0">
      <Header
        title="Analyze Email"
        description="Comprehensive 11-Layer Email Forensic Investigation & Telemetry"
      />

      <div className="p-4 lg:p-6 space-y-6 flex-1 animate-fade-in">
        {/* Source Selector */}
        <div className="flex items-center justify-between border-b border-soc-border pb-3 flex-wrap gap-2">
          <div className="flex items-center gap-2">
            <button
              onClick={() => setSource("upload")}
              className={`flex items-center gap-2 px-4 py-2 rounded-md text-xs font-semibold uppercase tracking-wider transition-colors ${
                source === "upload"
                  ? "bg-accent/15 text-accent border border-accent/40"
                  : "text-slate-400 hover:text-slate-200 hover:bg-soc-surface-2"
              }`}
            >
              <Upload className="h-4 w-4" />
              <span>📤 Upload Email</span>
            </button>
            <button
              onClick={() => setSource("live")}
              className={`flex items-center gap-2 px-4 py-2 rounded-md text-xs font-semibold uppercase tracking-wider transition-colors ${
                source === "live"
                  ? "bg-accent/15 text-accent border border-accent/40"
                  : "text-slate-400 hover:text-slate-200 hover:bg-soc-surface-2"
              }`}
            >
              <Radio className="h-4 w-4" />
              <span>📬 Select from Live Mail</span>
            </button>
          </div>

          {analysisResult && (
            <button
              onClick={() => {
                setAnalysisResult(null);
              }}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium text-slate-400 hover:text-white hover:bg-soc-surface-3 transition-colors border border-soc-border"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              <span>Reset / Test Another</span>
            </button>
          )}
        </div>

        {source === "upload" && (
          <div className="space-y-6">
            {!analysisResult && (
              <>
                {/* File Upload Box + Raw Paste Toggle */}
                <Card surface={2}>
                  <div className="space-y-4">
                    <div className="border-2 border-dashed border-soc-border-light rounded-lg p-8 text-center hover:border-accent transition-colors relative">
                      <input
                        type="file"
                        accept=".eml,message/rfc822"
                        onChange={handleFileUpload}
                        disabled={analyzing}
                        className="absolute inset-0 opacity-0 cursor-pointer disabled:cursor-not-allowed"
                      />
                      <div className="flex flex-col items-center justify-center space-y-3 pointer-events-none">
                        <div className="p-3 rounded-full bg-soc-surface-3 text-accent">
                          <Upload className="h-6 w-6" />
                        </div>
                        <div>
                          <p className="text-sm font-medium text-slate-200">
                            {analyzing
                              ? "Running 11-layer forensic investigation..."
                              : "Drop .eml file here or click to browse"}
                          </p>
                          <p className="text-xs text-slate-500 mt-1">
                            RFC822 email format up to 4.5MB direct serverless analysis (10MB hard cap)
                          </p>
                        </div>
                      </div>
                    </div>

                    <div className="flex items-center justify-between border-t border-soc-border/60 pt-3">
                      <button
                        type="button"
                        onClick={() => setShowPasteBox(!showPasteBox)}
                        className="text-xs font-medium text-accent hover:text-accent-hover flex items-center gap-1.5"
                      >
                        <Terminal className="h-3.5 w-3.5" />
                        <span>{showPasteBox ? "Hide Raw RFC822 Paste Input" : "Or Paste Raw Email / Headers"}</span>
                      </button>
                    </div>

                    {showPasteBox && (
                      <div className="space-y-3 pt-1">
                        <textarea
                          rows={6}
                          value={rawEmailText}
                          onChange={(e) => setRawEmailText(e.target.value)}
                          placeholder="Paste full RFC822 raw headers and email body here..."
                          className="w-full rounded-md bg-soc-surface border border-soc-border-light p-3 text-xs font-mono text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-accent"
                        />
                        <div className="flex justify-end">
                          <Button
                            variant="primary"
                            size="sm"
                            onClick={handleRawPasteAnalyze}
                            disabled={analyzing || !rawEmailText.trim()}
                            loading={analyzing}
                          >
                            Analyze Raw Email
                          </Button>
                        </div>
                      </div>
                    )}
                  </div>
                </Card>

                {/* 1-Click Instant Attack Scenarios */}
                <div className="space-y-3">
                  <div className="flex items-center justify-between">
                    <h3 className="text-sm font-semibold text-slate-300 flex items-center gap-2">
                      <Zap className="h-4 w-4 text-accent" />
                      <span>1-Click Instant Forensic Attack Scenarios</span>
                    </h3>
                    <span className="text-xs text-slate-500">Test full investigation instantly</span>
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
                    {SAMPLE_SCENARIOS.map((scenario) => (
                      <button
                        key={scenario.id}
                        disabled={analyzing}
                        onClick={() => handleSampleLoad(scenario.id)}
                        className="p-3.5 rounded-lg border border-soc-border bg-soc-surface-2 hover:bg-soc-surface-3 hover:border-accent/50 text-left transition-all group flex flex-col justify-between space-y-2.5 disabled:opacity-50"
                      >
                        <div>
                          <div className="flex items-center justify-between gap-2 mb-1">
                            <span className="text-xs font-semibold text-slate-200 group-hover:text-accent transition-colors">
                              {scenario.title}
                            </span>
                            <SeverityBadge severity={scenario.severity} size="sm" />
                          </div>
                          <p className="text-[0.6875rem] font-medium text-slate-400">
                            {scenario.subtitle}
                          </p>
                          <p className="text-xs text-slate-500 line-clamp-2 mt-1">
                            {scenario.description}
                          </p>
                        </div>
                        <div className="flex items-center gap-1 text-[0.6875rem] font-medium text-accent pt-1 border-t border-soc-border/50">
                          <span>Run Scenario</span>
                          <ChevronRight className="h-3 w-3" />
                        </div>
                      </button>
                    ))}
                  </div>
                </div>
              </>
            )}

            {analyzing && <SkeletonCard lines={10} />}

            {/* FULL FORENSIC INVESTIGATION REPORT */}
            {analysisResult && <ForensicReportView result={analysisResult} />}
          </div>
        )}

        {source === "live" && (
          <div className="space-y-4">
            {/* Fetch Limit Selector */}
            <div className="flex items-center gap-3 flex-wrap">
              <span className="text-xs text-slate-400 font-medium">Fetch Limit:</span>
              <div className="flex items-center gap-1">
                {[50, 100, 200].map((limit) => (
                  <button
                    key={limit}
                    onClick={() => setFetchLimit(limit)}
                    className={`text-xs font-medium px-3 py-1.5 rounded-md border transition-colors ${
                      fetchLimit === limit
                        ? "bg-accent/15 text-accent border-accent/40"
                        : "bg-soc-surface-2 text-slate-400 border-soc-border-light hover:text-slate-200"
                    }`}
                  >
                    {limit}
                  </button>
                ))}
              </div>
              <Button variant="ghost" size="sm" onClick={loadEmails}>
                Refresh
              </Button>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
              {/* Email List — strictly sorted newest first */}
              <div className="lg:col-span-2">
                <Card surface={2} noPadding>
                  <div className="p-3 border-b border-soc-border">
                    <SearchBar
                      value={search}
                      onChange={setSearch}
                      onClear={() => setSearch("")}
                      placeholder="Filter by sender or subject..."
                    />
                  </div>
                  <div className="max-h-[500px] overflow-y-auto scrollbar-thin">
                    {loadingEmails ? (
                      <div className="p-3">
                        <SkeletonList items={6} />
                      </div>
                    ) : emailError ? (
                      <ErrorState type="connection" onRetry={loadEmails} />
                    ) : filteredEmails.length === 0 ? (
                      <EmptyState
                        icon={<Mail className="h-8 w-8" />}
                        title="No emails found."
                        message={search ? "Try adjusting your filter." : "No live mail data available."}
                      />
                    ) : (
                      <div className="divide-y divide-soc-border">
                        {filteredEmails.map((email) => (
                          <button
                            key={email.uid}
                            onClick={() => setSelectedEmail(email)}
                            className={`flex items-center gap-3 w-full px-3 py-2.5 text-left hover:bg-soc-surface-2 transition-colors ${
                              selectedEmail?.uid === email.uid
                                ? "bg-soc-surface-2 border-l-2 border-l-accent"
                                : ""
                            }`}
                          >
                            <SeverityBadge severity={email.risk_status} />
                            <div className="flex-1 min-w-0">
                              <p className="text-sm text-slate-200 truncate">{email.sender}</p>
                              <p className="text-xs text-slate-400 truncate">{email.subject}</p>
                            </div>
                            <div className="text-right shrink-0">
                              <p className="text-xs text-slate-500">{formatDate(email.date)}</p>
                              <p className="text-[0.625rem] text-slate-600 font-mono mt-0.5">
                                UID: {email.uid}
                              </p>
                            </div>
                            <div className="shrink-0">
                              {email.analysis_state === "not_analyzed" ? (
                                <span className="text-xs text-slate-500">Not analyzed</span>
                              ) : (
                                <AnalysisStateBadge state={email.analysis_state} />
                              )}
                            </div>
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                </Card>
              </div>

              {/* Selected Email Details & Action */}
              <div>
                <Card surface={2}>
                  <CardHeader title="Selected Email" subtitle="Metadata & analysis preview" />
                  {selectedEmail ? (
                    <div className="space-y-3">
                      <div className="flex items-center gap-2">
                        <SeverityBadge severity={selectedEmail.risk_status} />
                        <AnalysisStateBadge state={selectedEmail.analysis_state} />
                      </div>
                      <dl className="space-y-2 text-sm">
                        <div>
                          <dt className="text-xs text-slate-500">Sender</dt>
                          <dd className="text-slate-200 truncate font-mono text-xs">
                            {selectedEmail.sender}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-xs text-slate-500">Subject</dt>
                          <dd className="text-slate-200 text-xs">{selectedEmail.subject}</dd>
                        </div>
                        <div>
                          <dt className="text-xs text-slate-500">Date</dt>
                          <dd className="text-slate-200 text-xs">{formatDate(selectedEmail.date)}</dd>
                        </div>
                        <div>
                          <dt className="text-xs text-slate-500">UID</dt>
                          <dd className="text-slate-300 font-mono text-xs">UID: {selectedEmail.uid}</dd>
                        </div>
                      </dl>
                      <div className="flex gap-2 pt-2 border-t border-soc-border">
                        <Button
                          variant="primary"
                          size="sm"
                          className="flex-1"
                          onClick={inspectSelectedEmail}
                          loading={selectedActionLoading}
                        >
                          <SearchIcon className="h-3.5 w-3.5" /> Run Full Forensic Analysis
                        </Button>
                      </div>
                    </div>
                  ) : (
                    <EmptyState
                      icon={<Mail className="h-8 w-8" />}
                      title="Select an email"
                      message="Click an email from the list to inspect details."
                    />
                  )}
                </Card>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
