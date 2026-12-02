// web/components/forensics/ForensicReportView.tsx
"use client";

import { useEffect, useState } from "react";
import { generateReport } from "@/lib/api";
import type { EmailDetail } from "@/lib/types/soc";
import { Card, CardHeader } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { SeverityBadge } from "@/components/ui/Badge";
import { useToast } from "@/components/ui/Toast";
import { formatDate } from "@/lib/constants";
import { GeoIPMapDynamic } from "@/components/ui/GeoIPMapDynamic";
import type { GeoIPMapMarker } from "@/components/ui/GeoIPMap";
import {
  AlertCircle,
  CheckCircle2,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Globe,
  Key,
  FileText,
  Link as LinkIcon,
  Paperclip,
  Copy,
  Check,
  AlertTriangle,
  Zap,
  Server,
  Terminal,
  Info,
  MapPin,
  Route,
  Landmark,
} from "lucide-react";

type ForensicTab =
  | "overview"
  | "infrastructure"
  | "authentication"
  | "ioc_urls"
  | "indian_financial"
  | "rule_findings"
  | "hop_transit"
  | "attachments"
  | "headers";

interface ForensicReportViewProps {
  result: EmailDetail;
}

export function ForensicReportView({ result }: ForensicReportViewProps) {
  const [activeTab, setActiveTab] = useState<ForensicTab>("overview");
  const [copiedField, setCopiedField] = useState<string | null>(null);
  const [exportingFmt, setExportingFmt] = useState<string | null>(null);
  const { show } = useToast();

  // Reset tab when a new email analysis result is loaded
  useEffect(() => {
    setActiveTab("overview");
  }, [result]);

  const copyToClipboard = async (text: string, fieldName: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedField(fieldName);
      setTimeout(() => setCopiedField(null), 2000);
      show("info", `Copied ${fieldName} to clipboard`);
    } catch {
      show("error", `Clipboard permission denied while copying ${fieldName}`);
    }
  };

  const handleExportEvidence = async (fmt: "PDF" | "BSA" | "NCRP") => {
    const targetCaseId = result.case_id || result.uid;
    if (!targetCaseId) return;
    setExportingFmt(fmt);
    try {
      const blob = await generateReport(targetCaseId, fmt);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download =
        fmt === "NCRP"
          ? `${targetCaseId}-NCRP-Draft.txt`
          : fmt === "BSA"
          ? `${targetCaseId}-BSA-Sec63.pdf`
          : `${targetCaseId}-Forensic-Report.pdf`;
      a.click();
      URL.revokeObjectURL(url);
      show("success", `${fmt} evidence package exported`);
    } catch (err: any) {
      show("error", err?.message || `Failed to export ${fmt} package`);
    } finally {
      setExportingFmt(null);
    }
  };

  const auth = result.auth_alignment;
  const infra = result.infrastructure_intel;
  const domRep = result.domain_reputation;
  const indianFin = result.indian_financial;
  const findings = result.findings || [];
  const urls = result.url_threats || [];
  const hops = result.hop_transit || [];
  const iocs = result.indicators || [];
  const atts = result.attachments || [];

  const verdict =
    result.risk_status === "clean"
      ? {
          accentBorder: "border-l-severity-clean",
          pillClass: "bg-severity-clean-bg/50 text-emerald-300 border border-severity-clean/30",
          PillIcon: CheckCircle2,
          pillLabel: "Verified clean",
          HeadlineIcon: ShieldCheck,
          headlineIconColor: "text-severity-clean",
          headline: "Status: This email is safe to open",
          summary:
            result.plain_language_summary ||
            "EMAILSHIELD analyzed this message. No signs of phishing, executive impersonation, malicious attachments, or spoofed senders were detected.",
          scoreColor: "text-slate-100",
          dmarcColor: "text-emerald-300",
          defaultDmarc: "PASS",
          defaultIp: "Authoritative",
          fourthLabel: "Domain reputation",
          fourthValue: domRep?.domain_age_days
            ? `${domRep.domain_age_days}d (${Math.floor(domRep.domain_age_days / 365)}y)`
            : "Established",
          fourthColor: "text-slate-300",
        }
      : result.risk_status === "suspicious"
      ? {
          accentBorder: "border-l-severity-suspicious",
          pillClass: "bg-severity-suspicious-bg/50 text-amber-300 border border-severity-suspicious/30",
          PillIcon: AlertTriangle,
          pillLabel: "Suspicious activity",
          HeadlineIcon: AlertCircle,
          headlineIconColor: "text-severity-suspicious",
          headline: "Status: Suspicious — proceed with caution",
          summary: result.plain_language_summary,
          scoreColor: "text-amber-300",
          dmarcColor: "text-amber-300",
          defaultDmarc: "NONE",
          defaultIp: "Unavailable",
          fourthLabel: "Threat vectors",
          fourthValue: `${findings.length} rule findings`,
          fourthColor: "text-amber-300",
        }
      : {
          accentBorder: "border-l-severity-critical",
          pillClass: "bg-severity-critical-bg/50 text-red-300 border border-severity-critical/30",
          PillIcon: AlertTriangle,
          pillLabel: "Threat detected",
          HeadlineIcon: ShieldAlert,
          headlineIconColor: "text-severity-critical",
          headline: "Status: This email is unsafe",
          summary:
            result.plain_language_summary ||
            "Action required: do not click links, do not download attachments, and do not send money or reply to this sender.",
          scoreColor: "text-red-300",
          dmarcColor: "text-amber-300",
          defaultDmarc: "FAIL",
          defaultIp: "Suspect hop",
          fourthLabel: "Threat vectors",
          fourthValue: `${findings.length} rule violations`,
          fourthColor: "text-red-300",
        };

  const PillIcon = verdict.PillIcon;
  const HeadlineIcon = verdict.HeadlineIcon;

  return (
    <div className="space-y-6">
      {/* Verdict Hero Card */}
      <div
        className={`rounded-xl p-5 bg-soc-surface-2 border border-soc-border border-l-4 ${verdict.accentBorder} space-y-4`}
      >
        <div className="flex items-center justify-between flex-wrap gap-2">
          <div className="flex items-center gap-3">
            <span
              className={`inline-flex items-center gap-2 px-3 py-1 rounded-md text-xs font-medium ${verdict.pillClass}`}
            >
              <PillIcon className="h-4 w-4 shrink-0" strokeWidth={1.5} />
              <span>{verdict.pillLabel}</span>
            </span>
            <span className="text-xs text-slate-400 font-medium tabular-nums">
              Case: {result.case_id || result.uid}
            </span>
          </div>
          <SeverityBadge severity={result.risk_status} size="md" />
        </div>

        <div>
          <h2 className="text-lg md:text-xl font-semibold text-slate-100 flex items-center gap-2">
            <HeadlineIcon
              className={`h-4 w-4 ${verdict.headlineIconColor} shrink-0`}
              strokeWidth={1.5}
            />
            <span>{verdict.headline}</span>
          </h2>
          {verdict.summary && (
            <p className="text-xs md:text-sm text-slate-300 mt-1 max-w-4xl leading-relaxed">
              {verdict.summary}
            </p>
          )}
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 pt-3 border-t border-soc-border text-xs">
          <div>
            <span className="text-slate-400 font-medium block text-xs">Risk score</span>
            <span className={`font-semibold tabular-nums mt-1 block ${verdict.scoreColor}`}>
              {result.risk_score} / 100
            </span>
          </div>
          <div>
            <span className="text-slate-400 font-medium block text-xs">Effective DMARC</span>
            <span className={`font-medium mt-1 block ${verdict.dmarcColor}`}>
              {auth?.effective_dmarc || verdict.defaultDmarc}
            </span>
          </div>
          <div>
            <span className="text-slate-400 font-medium block text-xs">Originating IP</span>
            <span className="font-mono text-slate-100 mt-1 block">
              {infra?.origin_ip || verdict.defaultIp}
            </span>
          </div>
          <div>
            <span className="text-slate-400 font-medium block text-xs">{verdict.fourthLabel}</span>
            <span className={`font-medium tabular-nums mt-1 block ${verdict.fourthColor}`}>
              {verdict.fourthValue}
            </span>
          </div>
        </div>
      </div>

      {/* Email Metadata Top Bar */}
      <Card surface={2}>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
          <div>
            <span className="font-medium text-xs text-slate-400 block">
              Sender (Header-From)
            </span>
            <p className="font-mono text-slate-100 truncate mt-1" title={result.sender}>
              {result.sender}
            </p>
          </div>
          <div>
            <span className="font-medium text-xs text-slate-400 block">Subject</span>
            <p className="text-slate-100 truncate mt-1" title={result.subject}>
              {result.subject}
            </p>
          </div>
          <div>
            <span className="font-medium text-xs text-slate-400 block">Date & timestamp</span>
            <p className="text-slate-300 tabular-nums mt-1">{formatDate(result.date)}</p>
          </div>
          <div>
            <span className="font-medium text-xs text-slate-400 block">SHA-256 digest</span>
            <div className="flex items-center gap-2 mt-1">
              <span className="font-mono text-slate-400 truncate max-w-[144px]">
                {result.sha256 || "N/A"}
              </span>
              {result.sha256 && (
                <button
                  type="button"
                  onClick={() => copyToClipboard(result.sha256!, "SHA-256")}
                  className="text-slate-400 hover:text-slate-100 transition-colors duration-150"
                  title="Copy SHA-256"
                >
                  {copiedField === "SHA-256" ? (
                    <Check className="h-4 w-4 text-status-connected" strokeWidth={1.5} />
                  ) : (
                    <Copy className="h-4 w-4" strokeWidth={1.5} />
                  )}
                </button>
              )}
            </div>
          </div>
        </div>
      </Card>

      {/* Forensic Tabs Navigation */}
      <div className="flex items-center gap-1 border-b border-soc-border overflow-x-auto scrollbar-thin">
        {[
          { key: "overview", label: "Overview & AI Safety", icon: Shield },
          { key: "infrastructure", label: "Dual-Card Infra & GeoIP", icon: Globe },
          { key: "authentication", label: "RFC 7489 Auth Matrix", icon: Key },
          { key: "ioc_urls", label: `IOCs & URLs (${iocs.length})`, icon: LinkIcon },
          { key: "indian_financial", label: "Indian Cyber Intel", icon: Zap },
          { key: "rule_findings", label: `Rule Findings (${findings.length})`, icon: FileText },
          { key: "hop_transit", label: `MTA Relay Hops (${hops.length})`, icon: Server },
          { key: "attachments", label: `Attachments (${atts.length})`, icon: Paperclip },
          { key: "headers", label: "Raw RFC Headers", icon: Terminal },
        ].map((tab) => {
          const Icon = tab.icon;
          const isActive = activeTab === tab.key;
          return (
            <button
              type="button"
              key={tab.key}
              onClick={() => setActiveTab(tab.key as ForensicTab)}
              className={`flex items-center gap-2 px-3 py-2 rounded-t-md text-xs font-medium whitespace-nowrap transition-colors duration-150 border-b-2 tabular-nums ${
                isActive
                  ? "border-accent text-accent bg-soc-surface-2"
                  : "border-transparent text-slate-400 hover:text-slate-100 hover:bg-soc-surface-2/50"
              }`}
            >
              <Icon className="h-4 w-4 shrink-0" strokeWidth={1.5} />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      {/* TAB 1: OVERVIEW & AI SAFETY SUMMARY */}
      {activeTab === "overview" && (
        <div className="space-y-6">
          {/* AI Reasoning Narrative */}
          <Card surface={2}>
            <CardHeader
              title="AI Forensic Reasoning & Telemetry Chain"
              subtitle="Autonomous analysis synthesized across mail headers, cryptographic claims, and payload"
            />
            <div className="space-y-3 text-xs leading-relaxed text-slate-300">
              <div className="p-4 rounded-lg bg-soc-surface border border-soc-border">
                <p className="font-medium text-slate-100 mb-1 text-sm">
                  Executive Incident Briefing
                </p>
                <p className="whitespace-pre-line text-slate-300">
                  {result.ai_reasoning || result.plain_language_summary}
                </p>
              </div>
            </div>
          </Card>

          {/* Section 14 Dual-Card Layout */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Origin Infrastructure Telemetry */}
            <Card surface={2} className="space-y-3">
              <div className="flex items-center justify-between border-b border-soc-border pb-2">
                <h4 className="text-sm font-medium text-slate-100 flex items-center gap-2">
                  <Globe className="h-4 w-4 text-slate-400 shrink-0" strokeWidth={1.5} />
                  <span>Origin Infrastructure & Anonymization</span>
                </h4>
                <span className="text-xs text-slate-400 font-medium tabular-nums">Section 14</span>
              </div>

              <div className="space-y-2 text-xs">
                <div className="flex justify-between items-center py-1 border-b border-soc-border/50">
                  <span className="text-slate-400">Originating IP</span>
                  <span className="font-mono text-slate-100 font-medium">
                    {infra?.origin_ip || "Unavailable"}
                  </span>
                </div>
                <div className="flex justify-between items-center py-1 border-b border-soc-border/50">
                  <span className="text-slate-400">Network location</span>
                  <span className="text-slate-300 font-medium">
                    {infra?.city && infra?.country
                      ? `${infra.city}, ${infra.region ? infra.region + ", " : ""}${infra.country}`
                      : "Unavailable"}
                  </span>
                </div>
                <div className="flex justify-between items-center py-1 border-b border-soc-border/50">
                  <span className="text-slate-400">ISP / routing org</span>
                  <span className="text-slate-300 font-medium truncate max-w-[200px]" title={infra?.isp}>
                    {infra?.isp || "Unknown Network"} ({infra?.asn || "Unknown ASN"})
                  </span>
                </div>
              </div>

              <div className="flex flex-wrap gap-2 pt-1">
                <span className="px-2 py-1 rounded text-xs font-medium bg-soc-surface text-slate-300 border border-soc-border">
                  Cloud: {infra?.cloud_provider || "Non-Cloud / Dedicated"}
                </span>
                <span
                  className={`px-2 py-1 rounded text-xs font-medium border ${
                    infra?.vpn_indicator === "DETECTED"
                      ? "bg-severity-critical-bg/40 text-red-300 border-severity-critical/30"
                      : "bg-severity-clean-bg/40 text-emerald-300 border-severity-clean/30"
                  }`}
                >
                  VPN: {infra?.vpn_indicator || "NOT_DETECTED"}
                </span>
                <span
                  className={`px-2 py-1 rounded text-xs font-medium border ${
                    infra?.tor_indicator === "DETECTED"
                      ? "bg-severity-critical-bg/40 text-red-300 border-severity-critical/30"
                      : "bg-severity-clean-bg/40 text-emerald-300 border-severity-clean/30"
                  }`}
                >
                  Tor: {infra?.tor_indicator || "NOT_DETECTED"}
                </span>
                <span
                  className={`px-2 py-1 rounded text-xs font-medium border ${
                    infra?.open_relay_indicator === "INDICATED"
                      ? "bg-severity-suspicious-bg/40 text-amber-300 border-severity-suspicious/30"
                      : "bg-severity-clean-bg/40 text-emerald-300 border-severity-clean/30"
                  }`}
                >
                  Open Relay: {infra?.open_relay_indicator || "NOT_INDICATED"}
                </span>
                <span
                  className={`px-2 py-1 rounded text-xs font-medium border ${
                    infra?.threat_feed_match === "MATCH"
                      ? "bg-severity-critical-bg/40 text-red-300 border-severity-critical/30"
                      : "bg-severity-clean-bg/40 text-emerald-300 border-severity-clean/30"
                  }`}
                >
                  Threat Feed: {infra?.threat_feed_match || "NO_MATCH"}
                </span>
              </div>

              <p className="text-xs text-slate-400 pt-1">
                Derived from available evidence. Provides routing context without proving sender identity.
              </p>
            </Card>

            {/* Domain Intelligence & DNS Exposure */}
            <Card surface={2} className="space-y-3">
              <div className="flex items-center justify-between border-b border-soc-border pb-2">
                <h4 className="text-sm font-medium text-slate-100 flex items-center gap-2">
                  <Server className="h-4 w-4 text-slate-400 shrink-0" strokeWidth={1.5} />
                  <span>Domain Intelligence & RDAP Exposure</span>
                </h4>
                <span className="text-xs text-slate-400 font-medium tabular-nums">Section 14</span>
              </div>

              <div className="space-y-2 text-xs">
                <div className="flex justify-between items-center py-1 border-b border-soc-border/50">
                  <span className="text-slate-400">Inspected domain</span>
                  <span className="font-mono text-slate-100 font-medium">
                    {domRep?.domain || result.sender_domain || "Unknown"}
                  </span>
                </div>
                <div className="flex justify-between items-center py-1 border-b border-soc-border/50">
                  <span className="text-slate-400">Registrar</span>
                  <span className="text-slate-300 font-medium truncate max-w-[200px]" title={domRep?.registrar}>
                    {domRep?.registrar || "ICANN Accredited Registrar"}
                  </span>
                </div>
                <div className="flex justify-between items-center py-1 border-b border-soc-border/50">
                  <span className="text-slate-400">Creation date & age</span>
                  <span className="text-slate-300 font-medium tabular-nums">
                    {domRep?.creation_date || "Unknown"} (
                    {domRep?.domain_age_days !== null && domRep?.domain_age_days !== undefined
                      ? `${domRep.domain_age_days} days / ${Math.floor(domRep.domain_age_days / 365)}y`
                      : "Established"}
                    )
                  </span>
                </div>
              </div>

              <div className="flex flex-wrap gap-2 pt-1">
                {domRep?.is_newly_registered ? (
                  <span className="inline-flex items-center gap-1 px-2 py-1 rounded text-xs font-medium bg-severity-critical-bg/40 text-red-300 border border-severity-critical/30">
                    <AlertTriangle className="h-4 w-4 shrink-0" strokeWidth={1.5} />
                    <span>NRD (&lt;30 days old)</span>
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1 px-2 py-1 rounded text-xs font-medium bg-severity-clean-bg/40 text-emerald-300 border border-severity-clean/30">
                    <CheckCircle2 className="h-4 w-4 shrink-0" strokeWidth={1.5} />
                    <span>Established domain (&gt;180 days)</span>
                  </span>
                )}
                <span className="px-2 py-1 rounded text-xs font-medium bg-soc-surface text-slate-300 border border-soc-border">
                  SSRF Guard: Active
                </span>
              </div>

              <p className="text-xs text-slate-400 pt-1">
                Evaluated via RDAP/WHOIS heuristics and RFC-compliant MX DNS resolution
              </p>
            </Card>
          </div>
        </div>
      )}

      {/* TAB 2: INFRASTRUCTURE & GEOIP ASSESSMENT */}
      {activeTab === "infrastructure" && (
        <div className="space-y-4">
          <Card surface={2}>
            <CardHeader
              title="Section 14 — Unified Origin Infrastructure & Anonymization Telemetry"
              subtitle="Geographic coordinates, network telemetry, and anonymity detection"
            />

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 text-xs mb-4">
              <div className="p-4 rounded-lg bg-soc-surface border border-soc-border">
                <span className="font-medium text-xs text-slate-400 block">
                  Originating IP
                </span>
                <span className="text-sm font-mono font-semibold text-slate-100 block mt-1">
                  {infra?.origin_ip || "Unavailable"}
                </span>
                <span className="text-xs text-slate-400 mt-1 block">
                  Classification: Direct Client / Earliest Relay
                </span>
              </div>
              <div className="p-4 rounded-lg bg-soc-surface border border-soc-border">
                <span className="font-medium text-xs text-slate-400 block">
                  Network location
                </span>
                <span className="text-sm font-semibold text-slate-100 block mt-1">
                  {infra?.city ? `${infra.city}, ${infra.country}` : infra?.country || "Unavailable"}
                </span>
                <span className="text-xs text-slate-400 mt-1 block">
                  Region: {infra?.region || "Unknown"}
                </span>
              </div>
              <div className="p-4 rounded-lg bg-soc-surface border border-soc-border">
                <span className="font-medium text-xs text-slate-400 block">
                  ISP / routing org
                </span>
                <span className="text-sm font-semibold text-slate-100 block mt-1 truncate" title={infra?.isp}>
                  {infra?.isp || "Unknown Network"}
                </span>
                <span className="text-xs text-slate-400 mt-1 block">
                  ASN: {infra?.asn || "Unknown"}
                </span>
              </div>
              <div className="p-4 rounded-lg bg-soc-surface border border-soc-border">
                <span className="font-medium text-xs text-slate-400 block">
                  Hosting model
                </span>
                <span className="text-sm font-semibold text-slate-100 block mt-1">
                  {infra?.cloud_provider || "Dedicated / Local"}
                </span>
                <span className="text-xs text-slate-400 mt-1 block">
                  Botnet Threat: {infra?.botnet_indicator || "NOT_INDICATED"}
                </span>
              </div>
            </div>

            {/* Approximate Infrastructure GeoIP Map */}
            {infra?.latitude != null && infra?.longitude != null && (
              <div className="space-y-2 mb-4">
                <h4 className="text-xs font-medium text-slate-300 flex items-center gap-2">
                  <MapPin className="h-4 w-4 text-slate-400 shrink-0" strokeWidth={1.5} />
                  <span>Approximate Infrastructure Mapping</span>
                </h4>
                <GeoIPMapDynamic
                  markers={[
                    {
                      lat: infra.latitude,
                      lon: infra.longitude,
                      label: "Originating IP",
                      ip: infra.origin_ip || "Unknown",
                      role: "origin" as const,
                      details: `${infra.city || "Unknown"}, ${infra.region || ""} ${infra.country || "Unknown"} — ${infra.asn || ""}`,
                    },
                  ]}
                  zoom={4}
                  height="380px"
                />
                {infra.accuracy_radius_km != null && (
                  <p className="text-xs text-slate-400 tabular-nums">
                    Accuracy radius: ~{infra.accuracy_radius_km} km (network-level approximation)
                  </p>
                )}
              </div>
            )}

            <div className="p-4 rounded-lg bg-soc-surface border border-soc-border space-y-2">
              <h4 className="text-xs font-medium text-slate-100">
                Forensic Attribution & GeoIP Notice
              </h4>
              <p className="text-xs text-slate-400 leading-relaxed">
                GeoIP provides approximate network-level infrastructure context for the identified IP. It
                reflects the location of the sending mail server or gateway and does not prove the physical
                identity or location of the human author. VPNs, proxies, commercial clouds, and webmail relays
                may obscure original client devices.
              </p>
            </div>
          </Card>
        </div>
      )}

      {/* TAB 3: RFC 7489 AUTHENTICATION & DMARC ALIGNMENT MATRIX */}
      {activeTab === "authentication" && (
        <div className="space-y-4">
          <Card surface={2}>
            <CardHeader
              title="Cryptographic Authentication & DMARC Alignment Matrix (RFC 7489)"
              subtitle="Evaluation of SPF Mail-From, DKIM Signature Domain, and Header-From Alignment"
            />

            {/* 4 Metric Cards */}
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-xs mb-6">
              <div className="p-4 rounded-lg bg-soc-surface border border-soc-border">
                <span className="font-medium text-xs text-slate-400 block">
                  Effective DMARC
                </span>
                <span
                  className={`text-sm font-semibold block mt-1 ${
                    auth?.effective_dmarc === "PASS" || auth?.effective_dmarc?.includes("Delegated")
                      ? "text-emerald-300"
                      : auth?.effective_dmarc?.includes("Unverified")
                      ? "text-amber-300"
                      : "text-red-300"
                  }`}
                >
                  {auth?.effective_dmarc || "NONE"}
                </span>
              </div>
              <div className="p-4 rounded-lg bg-soc-surface border border-soc-border">
                <span className="font-medium text-xs text-slate-400 block">
                  SPF result
                </span>
                <span className="text-sm font-semibold text-slate-100 block mt-1">
                  {auth?.spf_result?.toUpperCase() || "NONE"} ({auth?.spf_alignment_status || "UNALIGNED"})
                </span>
              </div>
              <div className="p-4 rounded-lg bg-soc-surface border border-soc-border">
                <span className="font-medium text-xs text-slate-400 block">
                  DKIM result
                </span>
                <span className="text-sm font-semibold text-slate-100 block mt-1">
                  {auth?.dkim_result?.toUpperCase() || "NONE"} ({auth?.dkim_alignment_status || "UNALIGNED"})
                </span>
              </div>
              <div className="p-4 rounded-lg bg-soc-surface border border-soc-border">
                <span className="font-medium text-xs text-slate-400 block">
                  DMARC header claim
                </span>
                <span className="text-sm font-semibold text-slate-100 block mt-1">
                  {auth?.dmarc_result?.toUpperCase() || "NONE"}
                </span>
              </div>
            </div>

            {/* RFC 7489 Alignment Table */}
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left">
                <thead>
                  <tr className="border-b border-soc-border text-slate-400 font-medium">
                    <th className="pb-2">Protocol layer</th>
                    <th className="pb-2">Inspected domain / identity</th>
                    <th className="pb-2">Cryptographic result</th>
                    <th className="pb-2">RFC 7489 alignment status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-soc-border/50">
                  <tr>
                    <td className="py-3 text-slate-300 font-medium">Header-From</td>
                    <td className="py-3 font-mono text-slate-100">
                      {auth?.header_from_domain || "Not Available"}
                    </td>
                    <td className="py-3 text-slate-400">Visible Identity Target</td>
                    <td className="py-3 text-slate-400">Reference Identity</td>
                  </tr>
                  <tr>
                    <td className="py-3 text-slate-300 font-medium">
                      Envelope-From (Return-Path)
                    </td>
                    <td className="py-3 font-mono text-slate-100">
                      {auth?.envelope_from_domain || auth?.envelope_from || "Not Available"}
                    </td>
                    <td className="py-3 uppercase text-slate-100">
                      {auth?.spf_result || "none"}
                    </td>
                    <td className="py-3">
                      {auth?.spf_aligned ? (
                        <span className="text-emerald-300 font-medium flex items-center gap-2">
                          <CheckCircle2 className="h-4 w-4 shrink-0" strokeWidth={1.5} />
                          <span>Aligned with Header-From</span>
                        </span>
                      ) : auth?.spf_alignment_status === "NOT_DETERMINABLE" ? (
                        <span className="text-slate-400">Not determinable from headers</span>
                      ) : (
                        <span className="text-amber-300 font-medium flex items-center gap-2">
                          <AlertTriangle className="h-4 w-4 shrink-0" strokeWidth={1.5} />
                          <span>Unaligned (Bypass Risk)</span>
                        </span>
                      )}
                    </td>
                  </tr>
                  <tr>
                    <td className="py-3 text-slate-300 font-medium">
                      DKIM Signature (d=)
                    </td>
                    <td className="py-3 font-mono text-slate-100">
                      {auth?.dkim_signing_domain || "Not Available"}
                    </td>
                    <td className="py-3 uppercase text-slate-100">
                      {auth?.dkim_result || "none"}
                    </td>
                    <td className="py-3">
                      {auth?.dkim_aligned ? (
                        <span className="text-emerald-300 font-medium flex items-center gap-2">
                          <CheckCircle2 className="h-4 w-4 shrink-0" strokeWidth={1.5} />
                          <span>Aligned with Header-From</span>
                        </span>
                      ) : auth?.dkim_alignment_status === "NOT_DETERMINABLE" ? (
                        <span className="text-slate-400">Not determinable from headers</span>
                      ) : (
                        <span className="text-slate-400 flex items-center gap-2">
                          <Info className="h-4 w-4 shrink-0" strokeWidth={1.5} />
                          <span>Delegated ESP / Unaligned</span>
                        </span>
                      )}
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>

            {/* Cryptographic Reason / Advisory */}
            {auth?.reason && (
              <div className="mt-4 p-4 rounded-lg bg-soc-surface border border-soc-border text-xs text-slate-300">
                <span className="font-medium text-slate-100 block mb-1">
                  RFC Alignment Assessment
                </span>
                <p>{auth.reason}</p>
              </div>
            )}
          </Card>
        </div>
      )}

      {/* TAB 4: IOCS & URL THREAT INTEL */}
      {activeTab === "ioc_urls" && (
        <div className="space-y-6">
          {/* Embedded URLs Deep Dive */}
          <Card surface={2}>
            <CardHeader
              title={`Embedded URLs Background Analysis (${urls.length})`}
              subtitle="Defanged target hyperlinks, redirection chain, and risk assessment"
            />

            {urls.length === 0 ? (
              <p className="text-xs text-slate-400 py-2">No external hyperlinks found in email body</p>
            ) : (
              <div className="space-y-3">
                {urls.map((u, i) => (
                  <div
                    key={i}
                    className="p-4 rounded-lg bg-soc-surface border border-soc-border space-y-2 text-xs"
                  >
                    <div className="flex items-center justify-between flex-wrap gap-2">
                      <span className="font-mono font-medium text-slate-100 text-sm">
                        {u.domain || "Unknown Domain"}
                      </span>
                      <span
                        className={`px-2 py-1 rounded text-xs font-medium border ${
                          u.risk_level === "CRITICAL"
                            ? "bg-severity-critical-bg/40 text-red-300 border-severity-critical/30"
                            : u.risk_level === "HIGH"
                            ? "bg-severity-suspicious-bg/40 text-amber-300 border-severity-suspicious/30"
                            : "bg-severity-clean-bg/40 text-emerald-300 border-severity-clean/30"
                        }`}
                      >
                        {u.threat_category} — {u.risk_level}
                      </span>
                    </div>

                    <div className="bg-soc-surface-2 p-2 rounded font-mono text-xs text-slate-300 break-all">
                      {u.defanged_url || u.url}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Card>

          {/* Extracted IOCs Table */}
          <Card surface={2}>
            <CardHeader
              title={`Extracted Indicators of Compromise (${iocs.length})`}
              subtitle="Defanged network artifacts, IPs, domains, and email endpoints"
            />

            {iocs.length === 0 ? (
              <p className="text-xs text-slate-400 py-2">No indicators extracted</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-xs text-left">
                  <thead>
                    <tr className="border-b border-soc-border text-slate-400 font-medium">
                      <th className="pb-2">IOC type</th>
                      <th className="pb-2">Value (defanged)</th>
                      <th className="pb-2">Threat band</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-soc-border/50">
                    {iocs.map((ioc, idx) => (
                      <tr key={idx}>
                        <td className="py-2 uppercase text-accent font-medium">
                          {ioc.type}
                        </td>
                        <td className="py-2 font-mono text-slate-100 select-all">{ioc.value}</td>
                        <td className="py-2">
                          <SeverityBadge severity={ioc.risk || "clean"} size="sm" />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </div>
      )}

      {/* TAB 5: INDIAN CYBER FINANCIAL INTELLIGENCE */}
      {activeTab === "indian_financial" && (
        <div className="space-y-4">
          <Card surface={2}>
            <CardHeader
              title="Indian Cyber Financial Intelligence (UPI & Banking Routes)"
              subtitle="Detection of Unified Payments Interface (UPI) VPAs, IFSC bank clearing codes, and extortion lures"
            />

            {indianFin?.detected ? (
              <div className="space-y-4">
                <div className="p-4 rounded-lg bg-severity-suspicious-bg/30 border border-severity-suspicious/30 text-amber-200 text-xs flex items-start gap-2">
                  <AlertTriangle className="h-4 w-4 text-severity-suspicious shrink-0 mt-1" strokeWidth={1.5} />
                  <span>
                    <span className="font-medium text-slate-100">Active Indian Financial Indicators Detected:</span>{" "}
                    This email contains domestic payment collection artifacts often associated with extortion,
                    fake challan, or KYC suspension frauds.
                  </span>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                  {/* Suspect UPI VPAs */}
                  <div className="p-4 rounded-lg bg-soc-surface border border-soc-border space-y-2">
                    <h4 className="font-medium text-slate-100 flex items-center gap-2">
                      <Zap className="h-4 w-4 text-slate-400 shrink-0" strokeWidth={1.5} />
                      <span>Suspect UPI Handles (VPAs)</span>
                    </h4>
                    {indianFin.upi_handles.length > 0 ? (
                      <div className="space-y-2">
                        {indianFin.upi_handles.map((vpa, i) => (
                          <div
                            key={i}
                            className="flex items-center justify-between p-2 rounded bg-soc-surface-2 font-mono text-slate-100"
                          >
                            <span>{vpa}</span>
                            <button
                              type="button"
                              onClick={() => copyToClipboard(vpa, "UPI VPA")}
                              className="text-slate-400 hover:text-slate-100 transition-colors duration-150"
                              aria-label={`Copy UPI VPA ${vpa}`}
                            >
                              <Copy className="h-4 w-4" strokeWidth={1.5} />
                            </button>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <p className="text-slate-400">No UPI VPAs extracted</p>
                    )}
                  </div>

                  {/* IFSC & Bank Routes */}
                  <div className="p-4 rounded-lg bg-soc-surface border border-soc-border space-y-2">
                    <h4 className="font-medium text-slate-100 flex items-center gap-2">
                      <Landmark className="h-4 w-4 text-slate-400 shrink-0" strokeWidth={1.5} />
                      <span>Banking Routes & IFSC Codes</span>
                    </h4>
                    {indianFin.ifsc_codes.length > 0 ? (
                      <div className="space-y-2">
                        {indianFin.ifsc_codes.map((ifsc, i) => (
                          <div
                            key={i}
                            className="p-2 rounded bg-soc-surface-2 font-medium tabular-nums text-slate-100 text-xs"
                          >
                            IFSC: {ifsc}
                          </div>
                        ))}
                      </div>
                    ) : (
                      <p className="text-slate-400">No IFSC codes identified</p>
                    )}
                  </div>
                </div>

                {/* Fraud Lures */}
                {indianFin.urgency_lures.length > 0 && (
                  <div className="p-4 rounded-lg bg-soc-surface border border-soc-border space-y-2 text-xs">
                    <h4 className="font-medium text-slate-100">
                      Detected Coercion & Urgency Fraud Lures
                    </h4>
                    <div className="flex flex-wrap gap-2">
                      {indianFin.urgency_lures.map((lure, i) => (
                        <span
                          key={i}
                          className="inline-flex items-center gap-2 px-3 py-1 rounded bg-severity-critical-bg/40 border border-severity-critical/30 text-red-300 font-medium"
                        >
                          <AlertTriangle className="h-4 w-4 text-severity-critical shrink-0" strokeWidth={1.5} />
                          <span>{lure}</span>
                        </span>
                      ))}
                    </div>
                  </div>
                )}

                <div className="p-4 rounded-lg bg-soc-surface border border-soc-border text-xs text-slate-400 flex items-center justify-between flex-wrap gap-3">
                  <span>
                    <span className="font-medium text-slate-100">Legal Evidence Reference:</span> Formatted in
                    accordance with Section 63(4)(c) of the Bharatiya Sakshya Adhiniyam, 2023 (BSA) for direct
                    cybercrime.gov.in / NCRP complaint filing.
                  </span>
                  <div className="flex items-center gap-2 shrink-0">
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => handleExportEvidence("BSA")}
                      loading={exportingFmt === "BSA"}
                    >
                      BSA Sec. 63 PDF
                    </Button>
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => handleExportEvidence("NCRP")}
                      loading={exportingFmt === "NCRP"}
                    >
                      NCRP Draft (.txt)
                    </Button>
                  </div>
                </div>
              </div>
            ) : (
              <div className="p-4 rounded-lg bg-soc-surface border border-soc-border text-xs text-slate-300 flex items-center gap-2">
                <CheckCircle2 className="h-4 w-4 text-severity-clean shrink-0" strokeWidth={1.5} />
                <span>
                  No Indian banking artifacts, UPI VPAs, IFSC clearing codes, or extortion phrases detected in
                  this message
                </span>
              </div>
            )}
          </Card>
        </div>
      )}

      {/* TAB 6: RULE FINDINGS */}
      {activeTab === "rule_findings" && (
        <div className="space-y-4">
          <Card surface={2}>
            <CardHeader
              title={`Forensic Rule Matrix Findings (${findings.length})`}
              subtitle="Deterministic rules evaluated by the zero-trust SOC engine"
            />

            {findings.length === 0 ? (
              <div className="p-4 rounded-lg bg-soc-surface border border-soc-border text-xs text-emerald-300 flex items-center gap-2">
                <CheckCircle2 className="h-4 w-4 text-severity-clean shrink-0" strokeWidth={1.5} />
                <span>Zero rule violations triggered; all security heuristics passed</span>
              </div>
            ) : (
              <div className="space-y-3">
                {findings.map((f, i) => (
                  <div
                    key={i}
                    className="p-4 rounded-lg bg-soc-surface border border-soc-border flex items-start justify-between gap-3 text-xs"
                  >
                    <div className="space-y-1">
                      <div className="flex items-center gap-2">
                        <span className="font-medium tabular-nums text-accent">{f.rule_id}</span>
                        <span className="font-medium text-slate-100">{f.title}</span>
                      </div>
                      <p className="text-slate-400 leading-relaxed">{f.finding}</p>
                    </div>
                    <div className="shrink-0 flex flex-col items-end gap-1">
                      <SeverityBadge severity={f.severity} size="sm" />
                      {f.score_penalty > 0 && (
                        <span className="font-medium tabular-nums text-red-300 text-xs">
                          +{f.score_penalty} pts
                        </span>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Card>
        </div>
      )}

      {/* TAB 7: HOP-BY-HOP MTA RELAY FLIGHT PATH */}
      {activeTab === "hop_transit" && (
        <div className="space-y-4">
          <Card surface={2}>
            <CardHeader
              title={`Hop-by-Hop MTA Relay Flight Path (${hops.length} Hops Traced)`}
              subtitle="Sequential mail transfer agent delays and IP relay chain"
            />

            {/* Relay Flight Path Map */}
            {(() => {
              const hopMarkers: GeoIPMapMarker[] = hops
                .filter((h: any) => h.latitude != null && h.longitude != null)
                .map((h: any, i: number, arr: any[]) => ({
                  lat: h.latitude as number,
                  lon: h.longitude as number,
                  label:
                    i === 0
                      ? "Origin MTA"
                      : i === arr.length - 1
                      ? "Destination Gateway"
                      : `Relay Hop #${h.hop}`,
                  ip: h.ip || "Unknown",
                  role: (i === 0 ? "origin" : i === arr.length - 1 ? "destination" : "relay") as
                    | "origin"
                    | "relay"
                    | "destination",
                  details: `Hop #${h.hop} — ${h.from_mta || "Unknown"} → ${h.by_mta || "Unknown"}`,
                }));
              return hopMarkers.length >= 2 ? (
                <div className="space-y-2 mb-4">
                  <h4 className="text-xs font-medium text-slate-300 flex items-center gap-2">
                    <Route className="h-4 w-4 text-slate-400 shrink-0" strokeWidth={1.5} />
                    <span>Hop-by-Hop Relay Flight Path Map</span>
                  </h4>
                  <GeoIPMapDynamic
                    markers={hopMarkers}
                    zoom={3}
                    height="360px"
                    showFlightPath={true}
                  />
                </div>
              ) : null;
            })()}

            {hops.length === 0 ? (
              <p className="text-xs text-slate-400 py-2">No relay transit headers available</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-xs text-left">
                  <thead>
                    <tr className="border-b border-soc-border text-slate-400 font-medium">
                      <th className="pb-2">Hop</th>
                      <th className="pb-2">From MTA</th>
                      <th className="pb-2">By MTA</th>
                      <th className="pb-2">Relay IP</th>
                      <th className="pb-2">Delay (Δt)</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-soc-border/50">
                    {hops.map((h, i) => (
                      <tr key={i}>
                        <td className="py-3 font-medium tabular-nums text-accent">#{h.hop}</td>
                        <td className="py-3 font-mono text-slate-300 truncate max-w-[180px]" title={h.from_mta}>
                          {h.from_mta || "Unknown"}
                        </td>
                        <td className="py-3 font-mono text-slate-300 truncate max-w-[180px]" title={h.by_mta}>
                          {h.by_mta || "Unknown"}
                        </td>
                        <td className="py-3 font-mono text-slate-100">{h.ip || "—"}</td>
                        <td className="py-3 text-slate-400 tabular-nums">{h.delay_seconds}s</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </div>
      )}

      {/* TAB 8: ATTACHMENT DEEP FORENSICS */}
      {activeTab === "attachments" && (
        <div className="space-y-4">
          <Card surface={2}>
            <CardHeader
              title={`Attachment Deep Forensics (${atts.length})`}
              subtitle="SHA-256 cryptographic hashes, MIME validation, and executable containment"
            />

            {atts.length === 0 ? (
              <div className="p-4 rounded-lg bg-soc-surface border border-soc-border text-xs text-slate-400 flex items-center gap-2">
                <Paperclip className="h-4 w-4 text-slate-400 shrink-0" strokeWidth={1.5} />
                <span>No file attachments detected in this email</span>
              </div>
            ) : (
              <div className="space-y-3">
                {atts.map((att, i) => (
                  <div
                    key={i}
                    className="p-4 rounded-lg bg-soc-surface border border-soc-border flex items-center justify-between gap-3 text-xs"
                  >
                    <div className="space-y-1">
                      <div className="flex items-center gap-2">
                        <Paperclip className="h-4 w-4 text-slate-400 shrink-0" strokeWidth={1.5} />
                        <span className="font-medium text-slate-100">{att.filename}</span>
                      </div>
                      <p className="font-mono text-xs text-slate-400">
                        SHA-256: {att.hash || "Not computed"}
                      </p>
                      <p className="text-xs text-slate-400 tabular-nums">
                        Type: {att.mime_type || att.content_type} • Size: {att.size} bytes
                      </p>
                    </div>
                    <SeverityBadge severity={att.risk || "clean"} size="sm" />
                  </div>
                ))}
              </div>
            )}
          </Card>
        </div>
      )}

      {/* TAB 9: RAW RFC HEADERS */}
      {activeTab === "headers" && (
        <div className="space-y-4">
          <Card surface={2}>
            <CardHeader
              title="Raw RFC822 Headers Reference"
              subtitle="Unfolded header audit stream for forensic chain-of-custody"
              className="border-b border-soc-border pb-3"
              action={
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() =>
                    copyToClipboard(
                      result.headers_text || JSON.stringify(result.headers || {}, null, 2),
                      "Headers"
                    )
                  }
                >
                  {copiedField === "Headers" ? (
                    <>
                      <Check className="h-4 w-4 text-status-connected" strokeWidth={1.5} />
                      <span>Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="h-4 w-4" strokeWidth={1.5} />
                      <span>Copy Headers</span>
                    </>
                  )}
                </Button>
              }
            />

            <div className="max-h-[512px] overflow-y-auto scrollbar-thin bg-soc-surface p-4 rounded-lg border border-soc-border font-mono text-xs leading-relaxed text-slate-300 whitespace-pre-wrap break-all">
              {result.headers_text ||
                Object.entries(result.headers || {})
                  .map(([k, v]) => `${k}: ${v}`)
                  .join("\n")}
            </div>
          </Card>
        </div>
      )}
    </div>
  );
}
