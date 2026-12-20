"use client";

import { useCallback, useEffect, useState } from "react";
import Sidebar from "@/components/Sidebar";
import MitreHeatmap, { NgfwThreat } from "@/components/ngfw/MitreHeatmap";
import MicroSegmentationPanel, {
  MicroPolicy,
  Segment,
} from "@/components/ngfw/MicroSegmentationPanel";
import EnsembleAndPlaybooks, {
  ModelInfo,
  PlaybookRun,
} from "@/components/ngfw/EnsembleAndPlaybooks";
import { io } from "socket.io-client";
import { RefreshCw, Radar } from "lucide-react";

const API_BASE = "http://127.0.0.1:5000";

export default function NgfwCommandPage() {
  const [models, setModels] = useState<ModelInfo[]>([]);
  const [segments, setSegments] = useState<Segment[]>([]);
  const [policies, setPolicies] = useState<MicroPolicy[]>([]);
  const [tactics, setTactics] = useState<
    Array<{ id: string; name: string; color: string }>
  >([]);
  const [techniqueTacticMap, setTechniqueTacticMap] = useState<
    Record<string, string>
  >({});
  const [threats, setThreats] = useState<NgfwThreat[]>([]);
  const [playbookHistory, setPlaybookHistory] = useState<PlaybookRun[]>([]);
  const [loading, setLoading] = useState(true);

  const fetchAll = useCallback(async () => {
    try {
      const [overviewRes, policiesRes] = await Promise.all([
        fetch(`${API_BASE}/api/ngfw/overview`),
        fetch(`${API_BASE}/api/ngfw/policies`),
      ]);
      const overview = await overviewRes.json();
      const policyData = await policiesRes.json();

      setModels(overview.models || []);
      setSegments(overview.segments || policyData.segments || []);
      setTactics(overview.tactics || []);
      setTechniqueTacticMap(overview.technique_tactic_map || {});
      setThreats(overview.threats || []);
      setPlaybookHistory(overview.playbook_history || []);
      setPolicies(policyData.policies || []);
    } catch (err) {
      console.error("Failed to fetch NGFW data:", err);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const timer = setTimeout(() => {
      void fetchAll();
    }, 0);
    const interval = setInterval(fetchAll, 8000);

    const socket = io(API_BASE);
    socket.on("ngfw_threat", (threat: NgfwThreat) => {
      setThreats((prev) => [threat, ...prev].slice(0, 100));
    });

    return () => {
      clearTimeout(timer);
      clearInterval(interval);
      socket.disconnect();
    };
  }, [fetchAll]);

  return (
    <div className="flex min-h-screen bg-[#0b0c10] text-[#c5c6c7]">
      <Sidebar />
      <main className="flex-1 p-6 lg:p-8 space-y-6 overflow-x-hidden">
        {/* Header */}
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-[#45a29e]/20 pb-4">
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-xl bg-[#1f2833] border border-[#66fcf1]/30">
              <Radar className="w-6 h-6 text-[#66fcf1]" />
            </div>
            <div>
              <h1 className="text-xl font-bold text-white tracking-wide">
                NGFW Command Center
              </h1>
              <p className="text-xs text-zinc-400">
                MITRE ATT&CK Kill Chain • Zero Trust Micro-Segmentation • 5-Model AI Ensemble • SOAR & CEF SIEM
              </p>
            </div>
          </div>

          <button
            onClick={fetchAll}
            className="flex items-center gap-2 text-xs font-bold bg-[#1f2833] hover:bg-[#45a29e] hover:text-[#0b0c10] text-[#66fcf1] border border-[#45a29e]/30 px-4 py-2 rounded-xl transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
        </div>

        {/* MITRE ATT&CK Heatmap */}
        <MitreHeatmap
          threats={threats}
          tactics={tactics}
          techniqueTacticMap={techniqueTacticMap}
        />

        {/* Zero Trust Micro-Segmentation */}
        <MicroSegmentationPanel
          segments={segments}
          policies={policies}
          onRefresh={fetchAll}
        />

        {/* AI Ensemble, SOAR Playbooks, SIEM CEF */}
        <EnsembleAndPlaybooks
          models={models}
          playbookHistory={playbookHistory}
          onPlaybookExecuted={fetchAll}
        />
      </main>
    </div>
  );
}
