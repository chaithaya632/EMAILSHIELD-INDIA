// web/app/attack-graph/page.tsx
"use client";

import { useEffect, useState, useRef, useCallback } from "react";
import Link from "next/link";
import { fetchAttackGraph } from "@/lib/api";
import type { AttackGraphData, GraphNode, Severity } from "@/lib/types/soc";
import { Card } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { SeverityBadge } from "@/components/ui/Badge";
import { FilterBar, FilterChip } from "@/components/ui/SearchBar";
import { SkeletonCard } from "@/components/ui/Skeleton";
import { EmptyState, ErrorState } from "@/components/ui/States";
import { Header } from "@/components/Header";
import { SEVERITY_DOT } from "@/lib/constants";
import {
  Network,
  ZoomIn,
  ZoomOut,
  Maximize,
  RotateCcw,
  RefreshCw,
  ExternalLink,
} from "lucide-react";

const nodeColors: Record<GraphNode["type"], string> = {
  case: "#2BB7A9",
  email: "#E2E8F0",
  ip: "#60A5FA",
  domain: "#94A3B8",
  url: "#F59E0B",
};

const nodeTypeLabels: Record<GraphNode["type"], string> = {
  case: "Case",
  email: "Email",
  ip: "IP address",
  domain: "Domain",
  url: "URL",
};

const SEVERITY_FILTERS: { value: Severity; label: string }[] = [
  { value: "critical", label: "Critical" },
  { value: "high", label: "High" },
  { value: "suspicious", label: "Suspicious" },
  { value: "clean", label: "Clean" },
];

export default function AttackGraphPage() {
  const [data, setData] = useState<AttackGraphData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(false);
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);
  const [sevFilter, setSevFilter] = useState<Set<Severity>>(new Set());
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [dragging, setDragging] = useState(false);
  const dragStart = useRef({ x: 0, y: 0 });

  const load = useCallback(() => {
    setLoading(true);
    setError(false);
    fetchAttackGraph()
      .then(setData)
      .catch(() => setError(true))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const toggleSev = (s: Severity) => {
    setSevFilter((prev) => {
      const next = new Set(prev);
      if (next.has(s)) next.delete(s);
      else next.add(s);
      return next;
    });
  };

  const fitGraph = () => {
    setZoom(1);
    setPan({ x: 0, y: 0 });
  };

  const resetAll = () => {
    setSevFilter(new Set());
    setSelectedNode(null);
    setZoom(1);
    setPan({ x: 0, y: 0 });
  };

  const handleMouseDown = (e: React.MouseEvent) => {
    setDragging(true);
    dragStart.current = { x: e.clientX - pan.x, y: e.clientY - pan.y };
  };

  const handleMouseMove = (e: React.MouseEvent) => {
    if (!dragging) return;
    setPan({ x: e.clientX - dragStart.current.x, y: e.clientY - dragStart.current.y });
  };

  const handleMouseUp = () => setDragging(false);

  const filteredNodes = (data?.nodes ?? []).filter((n) => {
    if (sevFilter.size === 0) return true;
    return sevFilter.has(n.risk);
  });

  const nodeIds = new Set(filteredNodes.map((n) => n.id));
  const filteredEdges = (data?.edges ?? []).filter(
    (e) => nodeIds.has(e.source) && nodeIds.has(e.target)
  );

  // Position nodes in a circular formation if not explicitly positioned
  const count = filteredNodes.length;
  const radius = Math.min(220, Math.max(120, count * 25));
  const centerX = 320;
  const centerY = 240;

  const layoutedNodes = filteredNodes.map((n, i) => {
    const angle = (2 * Math.PI * i) / Math.max(count, 1);
    return {
      ...n,
      x: n.x ?? centerX + radius * Math.cos(angle),
      y: n.y ?? centerY + radius * Math.sin(angle),
    };
  });

  const selectedEdges = selectedNode
    ? filteredEdges.filter((e) => e.source === selectedNode.id || e.target === selectedNode.id)
    : [];

  return (
    <div className="flex flex-col flex-1 min-w-0">
      <Header
        title="Attack Graph"
        description="Visualize relationships between emails, indicators, and incident cases"
        actions={
          <Button variant="secondary" size="sm" onClick={load}>
            <RefreshCw className="h-4 w-4 text-slate-300" strokeWidth={1.5} />
            <span>Refresh</span>
          </Button>
        }
      />

      <div className="p-6 lg:p-8 max-w-[1440px] mx-auto w-full space-y-6 flex-1 animate-fade-in">
        {/* Controls */}
        <Card surface={2}>
          <div className="flex items-center justify-between flex-wrap gap-3">
            <div className="flex items-center gap-3 flex-wrap">
              <span className="text-xs text-slate-400 font-medium">Risk filter</span>
              <FilterBar>
                {SEVERITY_FILTERS.map((sev) => (
                  <FilterChip
                    key={sev.value}
                    label={sev.label}
                    active={sevFilter.size === 0 || sevFilter.has(sev.value)}
                    onClick={() => toggleSev(sev.value)}
                  />
                ))}
              </FilterBar>
            </div>
          </div>
        </Card>

        {loading ? (
          <SkeletonCard lines={10} />
        ) : error ? (
          <ErrorState type="connection" onRetry={load} />
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-4 gap-4 items-start">
            {/* Graph Canvas */}
            <div className="lg:col-span-3">
              <Card surface={2} noPadding>
                <div className="flex items-center justify-between gap-3 px-4 py-3 border-b border-soc-border">
                  <div className="flex items-center gap-3 min-w-0">
                    <p className="text-sm font-medium text-slate-100 truncate">
                      Interactive Forensic Topology
                    </p>
                    <span className="text-xs font-mono text-slate-400 tabular-nums hidden sm:inline">
                      {layoutedNodes.length} nodes · {filteredEdges.length} edges
                    </span>
                  </div>
                  <div className="flex items-center gap-1 shrink-0">
                    <button
                      type="button"
                      onClick={() => setZoom((z) => Math.max(0.3, z - 0.1))}
                      className="p-2 rounded-lg hover:bg-soc-surface-3 text-slate-400 hover:text-slate-100 transition-colors duration-150 ease-[cubic-bezier(0.22,1,0.36,1)]"
                      aria-label="Zoom out"
                      title="Zoom out"
                    >
                      <ZoomOut className="h-4 w-4" strokeWidth={1.5} />
                    </button>
                    <span className="text-xs text-slate-400 font-mono tabular-nums w-12 text-center">
                      {Math.round(zoom * 100)}%
                    </span>
                    <button
                      type="button"
                      onClick={() => setZoom((z) => Math.min(3, z + 0.1))}
                      className="p-2 rounded-lg hover:bg-soc-surface-3 text-slate-400 hover:text-slate-100 transition-colors duration-150 ease-[cubic-bezier(0.22,1,0.36,1)]"
                      aria-label="Zoom in"
                      title="Zoom in"
                    >
                      <ZoomIn className="h-4 w-4" strokeWidth={1.5} />
                    </button>
                    <button
                      type="button"
                      onClick={fitGraph}
                      className="p-2 rounded-lg hover:bg-soc-surface-3 text-slate-400 hover:text-slate-100 transition-colors duration-150 ease-[cubic-bezier(0.22,1,0.36,1)]"
                      aria-label="Fit graph to view"
                      title="Fit graph to view"
                    >
                      <Maximize className="h-4 w-4" strokeWidth={1.5} />
                    </button>
                    <button
                      type="button"
                      onClick={resetAll}
                      className="p-2 rounded-lg hover:bg-soc-surface-3 text-slate-400 hover:text-slate-100 transition-colors duration-150 ease-[cubic-bezier(0.22,1,0.36,1)]"
                      aria-label="Reset view and filters"
                      title="Reset view and filters"
                    >
                      <RotateCcw className="h-4 w-4" strokeWidth={1.5} />
                    </button>
                  </div>
                </div>

                <div
                  className="h-[512px] overflow-hidden relative cursor-grab active:cursor-grabbing bg-soc-surface grid-bg"
                  onMouseDown={handleMouseDown}
                  onMouseMove={handleMouseMove}
                  onMouseUp={handleMouseUp}
                  onMouseLeave={handleMouseUp}
                >
                  {layoutedNodes.length === 0 ? (
                    <div className="h-full flex items-center justify-center">
                      <EmptyState
                        icon={<Network className="h-8 w-8 text-slate-400" strokeWidth={1.5} />}
                        title="No attack nodes found"
                        message="No attack relationships or cases match your current filters"
                      />
                    </div>
                  ) : (
                    <svg
                      viewBox="0 0 640 480"
                      preserveAspectRatio="xMidYMid meet"
                      className="w-full h-full"
                      style={{
                        transform: `translate(${pan.x}px, ${pan.y}px) scale(${zoom})`,
                        transformOrigin: "center center",
                      }}
                    >
                      {/* Edges */}
                      {filteredEdges.map((e, i) => {
                        const s = layoutedNodes.find((n) => n.id === e.source);
                        const t = layoutedNodes.find((n) => n.id === e.target);
                        if (!s || !t) return null;
                        return (
                          <line
                            key={i}
                            x1={s.x}
                            y1={s.y}
                            x2={t.x}
                            y2={t.y}
                            stroke="#36516C"
                            strokeWidth={1.5}
                            strokeDasharray={e.type === "similar" ? "4 4" : undefined}
                          />
                        );
                      })}

                      {/* Nodes */}
                      {layoutedNodes.map((n) => {
                        const color = nodeColors[n.type] ?? "#94A3B8";
                        const isSelected = selectedNode?.id === n.id;
                        return (
                          <g
                            key={n.id}
                            transform={`translate(${n.x}, ${n.y})`}
                            onMouseDown={(e) => e.stopPropagation()}
                            onClick={(e) => {
                              e.stopPropagation();
                              setSelectedNode(n);
                            }}
                            className="cursor-pointer"
                          >
                            <circle
                              r={isSelected ? 18 : 14}
                              fill={color}
                              stroke={isSelected ? "#2BB7A9" : "#1B3048"}
                              strokeWidth={isSelected ? 3 : 2}
                              className="transition-opacity duration-150 ease-[cubic-bezier(0.22,1,0.36,1)] hover:opacity-85"
                            />
                            <text
                              y={32}
                              textAnchor="middle"
                              className="text-xs fill-slate-300 font-mono pointer-events-none"
                            >
                              {n.value.length > 14 ? `${n.value.slice(0, 12)}…` : n.value}
                            </text>
                          </g>
                        );
                      })}
                    </svg>
                  )}
                </div>
              </Card>
            </div>

            {/* Node Detail & Legend */}
            <div className="space-y-4">
              <Card surface={2}>
                <p className="text-sm font-medium text-slate-100 mb-3">Selected Node</p>
                {selectedNode ? (
                  <div className="space-y-3">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-mono text-slate-400">{selectedNode.type}</span>
                      <SeverityBadge severity={selectedNode.risk} />
                    </div>
                    <div>
                      <p className="text-xs text-slate-400">Value</p>
                      <p className="text-sm text-slate-100 font-mono break-all mt-1">
                        {selectedNode.value}
                      </p>
                      <div className="mt-2">
                        {selectedNode.type === "case" ? (
                          <Link
                            href={`/investigations?id=${encodeURIComponent(selectedNode.id)}`}
                            className="inline-flex items-center gap-1 text-xs font-medium text-accent hover:text-accent-hover transition-colors duration-150 ease-[cubic-bezier(0.22,1,0.36,1)]"
                          >
                            <span>Open Case Investigation</span>
                            <ExternalLink className="h-4 w-4" strokeWidth={1.5} />
                          </Link>
                        ) : (
                          <Link
                            href={`/intel?q=${encodeURIComponent(selectedNode.value)}&type=${encodeURIComponent(selectedNode.type)}`}
                            className="inline-flex items-center gap-1 text-xs font-medium text-accent hover:text-accent-hover transition-colors duration-150 ease-[cubic-bezier(0.22,1,0.36,1)]"
                          >
                            <span>Inspect in Threat Intel</span>
                            <ExternalLink className="h-4 w-4" strokeWidth={1.5} />
                          </Link>
                        )}
                      </div>
                    </div>
                    <div>
                      <p className="text-xs text-slate-400 mb-2">Relationships</p>
                      {selectedEdges.length > 0 ? (
                        <div className="space-y-1">
                          {selectedEdges.map((e, i) => {
                            const other = e.source === selectedNode.id ? e.target : e.source;
                            const otherNode = layoutedNodes.find((n) => n.id === other);
                            return (
                              <div
                                key={i}
                                className="text-xs text-slate-300 p-2 bg-soc-surface rounded-lg border border-soc-border"
                              >
                                <span className="text-slate-400 font-mono">{e.type}</span>:{" "}
                                <span className="font-mono text-slate-100 break-all">
                                  {otherNode?.value ?? other}
                                </span>
                              </div>
                            );
                          })}
                        </div>
                      ) : (
                        <p className="text-xs text-slate-400">No relationships in current view</p>
                      )}
                    </div>
                  </div>
                ) : (
                  <EmptyState
                    icon={<Network className="h-8 w-8 text-slate-400" strokeWidth={1.5} />}
                    title="Select a node"
                    message="Click any node in the graph to inspect its relationships"
                  />
                )}
              </Card>

              {/* Legend */}
              <Card surface={2}>
                <p className="text-sm font-medium text-slate-100 mb-3">Legend</p>
                <div className="space-y-2">
                  {(Object.keys(nodeColors) as GraphNode["type"][]).map((t) => (
                    <div key={t} className="flex items-center gap-2">
                      <span
                        className="h-3 w-3 rounded-full shrink-0"
                        style={{ backgroundColor: nodeColors[t] }}
                      />
                      <span className="text-xs text-slate-300">{nodeTypeLabels[t]}</span>
                    </div>
                  ))}
                  <div className="border-t border-soc-border pt-3 mt-3 space-y-2">
                    {(["critical", "high", "suspicious", "clean"] as Severity[]).map((s) => (
                      <div key={s} className="flex items-center gap-2">
                        <span className={`h-2 w-2 rounded-full shrink-0 ${SEVERITY_DOT[s]}`} />
                        <span className="text-xs text-slate-300 capitalize">{s}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </Card>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
