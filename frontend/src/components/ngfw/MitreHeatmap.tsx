"use client";

import { useMemo } from "react";

export interface NgfwThreat {
  flow_id: string;
  src_ip?: string;
  threat_type: string;
  severity: string;
  confidence: number;
  mitre_attack: string;
  verdict: string;
  processing_time_ms: number;
  timestamp: string;
  reason?: string;
}

interface MitreTactic {
  id: string;
  name: string;
  color: string;
}

interface MitreHeatmapProps {
  threats: NgfwThreat[];
  tactics: MitreTactic[];
  techniqueTacticMap: Record<string, string>;
}

const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: "bg-rose-500",
  HIGH: "bg-orange-400",
  MEDIUM: "bg-amber-400",
  LOW: "bg-emerald-400",
};

export default function MitreHeatmap({
  threats,
  tactics,
  techniqueTacticMap,
}: MitreHeatmapProps) {
  const tacticCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    threats.forEach((t) => {
      const tactic = techniqueTacticMap[t.mitre_attack] || "TA0001";
      counts[tactic] = (counts[tactic] || 0) + 1;
    });
    return counts;
  }, [threats, techniqueTacticMap]);

  const maxCount = Math.max(...Object.values(tacticCounts), 1);

  const severityCounts = useMemo(() => {
    const counts: Record<string, number> = {
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
    };
    threats.forEach((t) => {
      const sev = (t.severity || "").toUpperCase();
      if (sev in counts) counts[sev]++;
    });
    return counts;
  }, [threats]);

  const topTechniques = useMemo(() => {
    const map: Record<string, number> = {};
    threats.forEach((t) => {
      if (t.mitre_attack && t.mitre_attack !== "NONE") {
        map[t.mitre_attack] = (map[t.mitre_attack] || 0) + 1;
      }
    });
    return Object.entries(map)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5);
  }, [threats]);

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
      {/* 14-Tactic Kill Chain Grid */}
      <div className="lg:col-span-2 bg-[#11151b] border border-[#45a29e]/20 rounded-2xl p-5">
        <div className="flex items-center justify-between mb-4">
          <h3 className="text-sm font-bold text-[#66fcf1] uppercase tracking-wider">
            MITRE ATT&CK Kill Chain Heatmap
          </h3>
          <span className="text-xs text-zinc-400 font-mono">
            {tactics.length} Tactics Monitored
          </span>
        </div>
        <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 gap-3">
          {tactics.map((tactic) => {
            const count = tacticCounts[tactic.id] || 0;
            const intensity = count / maxCount;
            return (
              <div
                key={tactic.id}
                className="relative overflow-hidden rounded-xl p-3 border transition-all"
                style={{
                  backgroundColor:
                    count > 0
                      ? `${tactic.color}22`
                      : "rgba(31, 40, 51, 0.35)",
                  borderColor:
                    count > 0 ? `${tactic.color}66` : "rgba(69, 162, 158, 0.15)",
                }}
              >
                <div className="text-[11px] font-medium text-zinc-300 truncate">
                  {tactic.name}
                </div>
                <div
                  className="text-xl font-bold font-mono mt-1"
                  style={{ color: count > 0 ? tactic.color : "#52525b" }}
                >
                  {count}
                </div>
                <div className="text-[10px] text-zinc-500 font-mono">
                  {tactic.id}
                </div>
                {count > 0 && (
                  <div
                    className="absolute bottom-0 left-0 h-1 transition-all"
                    style={{
                      width: `${Math.max(15, intensity * 100)}%`,
                      backgroundColor: tactic.color,
                    }}
                  />
                )}
              </div>
            );
          })}
        </div>
      </div>

      {/* Severity & Top Techniques */}
      <div className="bg-[#11151b] border border-[#45a29e]/20 rounded-2xl p-5 flex flex-col justify-between gap-5">
        <div>
          <h3 className="text-sm font-bold text-[#66fcf1] uppercase tracking-wider mb-3">
            Threat Breakdown
          </h3>
          <div className="bg-[#1f2833]/50 rounded-xl p-3 text-center mb-4 border border-[#45a29e]/15">
            <div className="text-2xl font-bold font-mono text-white">
              {threats.length}
            </div>
            <div className="text-[11px] text-zinc-400">
              Mapped Threat Events
            </div>
          </div>
          <div className="space-y-2">
            {Object.entries(severityCounts).map(([sev, count]) => (
              <div
                key={sev}
                className="flex items-center justify-between text-xs bg-[#1f2833]/30 px-3 py-2 rounded-lg"
              >
                <div className="flex items-center gap-2">
                  <span
                    className={`w-2 h-2 rounded-full ${
                      SEVERITY_COLORS[sev] || "bg-zinc-400"
                    }`}
                  />
                  <span className="text-zinc-300 font-mono">{sev}</span>
                </div>
                <span className="font-mono font-bold text-white">{count}</span>
              </div>
            ))}
          </div>
        </div>

        <div>
          <h4 className="text-xs font-bold text-zinc-400 uppercase tracking-wider mb-2">
            Top MITRE Techniques
          </h4>
          {topTechniques.length === 0 ? (
            <p className="text-xs text-zinc-500">No techniques triggered yet.</p>
          ) : (
            <div className="space-y-1.5">
              {topTechniques.map(([tech, count]) => (
                <div
                  key={tech}
                  className="flex items-center justify-between text-xs bg-[#0b0c10]/60 px-3 py-1.5 rounded-lg border border-zinc-800"
                >
                  <span className="font-mono text-[#66fcf1]">{tech}</span>
                  <span className="font-mono text-zinc-300">{count}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
