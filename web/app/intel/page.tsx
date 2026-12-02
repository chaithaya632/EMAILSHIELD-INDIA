// web/app/intel/page.tsx
"use client";

import { useEffect, useState, useCallback } from "react";
import { fetchIntel } from "@/lib/api";
import type { IntelResult } from "@/lib/types/soc";
import { Card, CardHeader } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { SeverityBadge } from "@/components/ui/Badge";
import { FilterBar, FilterChip } from "@/components/ui/SearchBar";
import { SkeletonCard } from "@/components/ui/Skeleton";
import { EmptyState, ErrorState } from "@/components/ui/States";
import { EvidenceBlock } from "@/components/ui/EvidenceBlock";
import { Header } from "@/components/Header";
import { GeoIPMapDynamic } from "@/components/ui/GeoIPMapDynamic";
import { Globe, Search, Lock, MapPin, Server, Shield, Network } from "lucide-react";

const INDICATOR_TYPES = [
  { key: "ip", label: "IP" },
  { key: "domain", label: "Domain" },
  { key: "url", label: "URL" },
  { key: "hash", label: "Hash" },
  { key: "email", label: "Email" },
];

export default function IntelPage() {
  const [query, setQuery] = useState("");
  const [type, setType] = useState("ip");
  const [result, setResult] = useState<IntelResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(false);
  const [searched, setSearched] = useState(false);

  const runSearch = useCallback((targetQuery: string, targetType: string) => {
    if (!targetQuery.trim()) return;
    setLoading(true);
    setError(false);
    setSearched(true);
    fetchIntel(targetQuery.trim(), targetType)
      .then(setResult)
      .catch(() => setError(true))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    if (typeof window !== "undefined") {
      const sp = new URLSearchParams(window.location.search);
      const qParam = sp.get("q");
      const tParam = sp.get("type");
      if (qParam) {
        const chosenType = tParam && INDICATOR_TYPES.some((t) => t.key === tParam) ? tParam : "ip";
        setQuery(qParam);
        setType(chosenType);
        runSearch(qParam, chosenType);
      }
    }
  }, [runSearch]);

  const handleSearch = () => {
    runSearch(query, type);
  };

  return (
    <div className="flex flex-col flex-1 min-w-0">
      <Header
        title="IOC / URL Intelligence"
        description="Indicator reputation, GeoIP, RDAP, and DNS lookup"
      />

      <div className="p-6 lg:p-8 max-w-[1440px] mx-auto w-full space-y-6 flex-1 animate-fade-in">
        {/* Search Bar */}
        <Card surface={2}>
          <div className="space-y-3">
            <div className="flex items-center gap-2">
              <div className="relative flex-1">
                <Search
                  className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-400 pointer-events-none"
                  strokeWidth={1.5}
                />
                <input
                  type="text"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && handleSearch()}
                  placeholder="Enter IP, domain, URL, hash, or email address"
                  className="w-full bg-soc-surface border border-soc-border-light rounded-lg pl-9 pr-4 py-2 text-sm text-slate-100 placeholder:text-slate-400 focus:outline-none focus:border-accent font-mono transition-colors duration-150"
                />
              </div>
              <Button variant="primary" size="md" onClick={handleSearch} loading={loading}>
                Search
              </Button>
            </div>

            <div className="flex items-center gap-2">
              <span className="text-xs text-slate-400 font-medium">Type</span>
              <FilterBar>
                {INDICATOR_TYPES.map((t) => (
                  <FilterChip
                    key={t.key}
                    label={t.label}
                    active={type === t.key}
                    onClick={() => setType(t.key)}
                  />
                ))}
              </FilterBar>
            </div>
          </div>
        </Card>

        {/* Results */}
        {loading && <SkeletonCard lines={8} />}
        {error && <ErrorState type="connection" onRetry={handleSearch} />}
        {!loading && !error && !result && searched && (
          <EmptyState
            icon={<Globe className="h-8 w-8" strokeWidth={1.5} />}
            title="No intelligence found"
            message="No threat data or reputation records found for this indicator"
          />
        )}

        {result && (
          <div className="space-y-4">
            {/* Overview Card */}
            <Card surface={2}>
              <CardHeader
                title="Indicator Overview"
                subtitle="Consolidated threat reputation"
                action={<SeverityBadge severity={result.risk} size="md" />}
              />
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                <div>
                  <p className="text-xs font-medium text-slate-400">Indicator</p>
                  <p className="text-sm text-slate-100 font-mono mt-1 truncate">{result.indicator}</p>
                </div>
                <div>
                  <p className="text-xs font-medium text-slate-400">Type</p>
                  <p className="text-sm text-slate-100 capitalize mt-1">{result.type}</p>
                </div>
                <div>
                  <p className="text-xs font-medium text-slate-400">Reputation</p>
                  <p className="text-sm text-slate-100 mt-1">{result.reputation ?? "Unknown"}</p>
                </div>
                <div>
                  <p className="text-xs font-medium text-slate-400">Access mode</p>
                  <p className="text-xs text-status-connected flex items-center gap-1 mt-1 font-medium">
                    <Lock className="h-4 w-4 shrink-0" strokeWidth={1.5} />
                    <span>Read-Only Verified</span>
                  </p>
                </div>
              </div>
            </Card>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {/* GeoIP */}
              {result.geoip && (
                <Card surface={2}>
                  <CardHeader title="Geolocation (Network Infrastructure)" subtitle="Autonomous System & GeoIP" />
                  <div className="space-y-3 text-sm">
                    <div className="flex items-center gap-2">
                      <MapPin className="h-4 w-4 text-slate-400 shrink-0" strokeWidth={1.5} />
                      <span className="text-slate-300">
                        {result.geoip.city ? `${result.geoip.city}, ` : ""}
                        {result.geoip.region ? `${result.geoip.region}, ` : ""}
                        {result.geoip.country}
                      </span>
                    </div>
                    <div className="flex items-center gap-2">
                      <Server className="h-4 w-4 text-slate-400 shrink-0" strokeWidth={1.5} />
                      <span className="text-slate-300 text-xs">{result.geoip.isp}</span>
                    </div>
                    {result.geoip.asn && (
                      <div className="flex items-center gap-2">
                        <Network className="h-4 w-4 text-slate-400 shrink-0" strokeWidth={1.5} />
                        <span className="text-slate-300 text-xs tabular-nums">
                          {result.geoip.asn}
                        </span>
                      </div>
                    )}
                    {result.geoip.lat != null && result.geoip.lon != null ? (
                      <div className="mt-2">
                        <GeoIPMapDynamic
                          markers={[
                            {
                              lat: result.geoip.lat,
                              lon: result.geoip.lon,
                              label: "Queried IP",
                              ip: result.indicator,
                              role: "origin" as const,
                              details: `${result.geoip.city || "Unknown"}, ${result.geoip.country} — ${result.geoip.isp}`,
                            },
                          ]}
                          zoom={5}
                          height="300px"
                        />
                      </div>
                    ) : (
                      <p className="text-xs text-slate-400">
                        Coordinates unavailable — no map marker was fabricated
                      </p>
                    )}
                  </div>
                </Card>
              )}

              {/* RDAP / Whois */}
              {result.rdap && (
                <Card surface={2}>
                  <CardHeader title="RDAP / Domain Registration" subtitle="Registrar and delegation info" />
                  <div className="space-y-2 text-sm">
                    <p className="text-slate-100">
                      <span className="text-slate-400 text-xs font-medium">Registrar:</span>{" "}
                      <span className="text-slate-300">{result.rdap.registrar}</span>
                    </p>
                    <p className="text-slate-100 tabular-nums">
                      <span className="text-slate-400 text-xs font-medium">Registered:</span>{" "}
                      <span className="text-slate-300">
                        {result.rdap.created && result.rdap.created !== "Unavailable"
                          ? new Date(result.rdap.created).toLocaleDateString()
                          : "Unavailable"}
                      </span>
                    </p>
                    <p className="text-slate-100 tabular-nums">
                      <span className="text-slate-400 text-xs font-medium">Expires:</span>{" "}
                      <span className="text-slate-300">
                        {result.rdap.expires && result.rdap.expires !== "Unavailable"
                          ? new Date(result.rdap.expires).toLocaleDateString()
                          : "Unavailable"}
                      </span>
                    </p>
                    <div className="flex gap-1 flex-wrap mt-2">
                      {result.rdap.status.map((s, i) => (
                        <span key={i} className="text-xs px-2 py-1 rounded bg-soc-surface-3 text-slate-300">
                          {s}
                        </span>
                      ))}
                    </div>
                  </div>
                </Card>
              )}

              {/* DNS */}
              {result.dns && result.dns.length > 0 && (
                <Card surface={2}>
                  <CardHeader title="DNS Records" subtitle="Domain Name System delegation" />
                  <div className="space-y-2">
                    {result.dns.map((rec, i) => (
                      <div key={i} className="flex items-center gap-2 text-sm">
                        <Network className="h-4 w-4 text-slate-400 shrink-0" strokeWidth={1.5} />
                        <span className="text-xs font-medium text-slate-400 uppercase w-24 shrink-0">
                          {rec.type}
                        </span>
                        <span className="text-slate-100 font-mono truncate text-xs">{rec.value}</span>
                      </div>
                    ))}
                  </div>
                </Card>
              )}

              {/* Authentication */}
              {result.authentication && (
                <Card surface={2}>
                  <CardHeader title="Authentication" subtitle="Email cryptographic records" />
                  <div className="flex items-start gap-3">
                    <Shield className="h-4 w-4 text-slate-400 shrink-0 mt-1" strokeWidth={1.5} />
                    <div className="text-xs space-y-1">
                      <p className="text-slate-400 font-medium">
                        SPF: <span className="font-mono font-normal text-slate-300">{result.authentication.spf}</span>
                      </p>
                      <p className="text-slate-400 font-medium">
                        DKIM: <span className="font-mono font-normal text-slate-300">{result.authentication.dkim}</span>
                      </p>
                      <p className="text-slate-400 font-medium">
                        DMARC: <span className="font-mono font-normal text-slate-300">{result.authentication.dmarc}</span>
                      </p>
                    </div>
                  </div>
                </Card>
              )}
            </div>

            {/* Evidence */}
            {result.evidence && result.evidence.length > 0 && (
              <Card surface={2}>
                <CardHeader title="Evidence" subtitle="Supporting evidence for this indicator" />
                <EvidenceBlock items={result.evidence} />
              </Card>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
