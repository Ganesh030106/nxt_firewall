"use client";

import { useState } from "react";
import { Cpu, Zap, FileCode2, Play, ShieldAlert, Fingerprint } from "lucide-react";

export interface ModelInfo {
  name: string;
  key: string;
  status: string;
  accuracy: string;
  latency: string;
  features: string;
}

export interface PlaybookRun {
  playbook: string;
  playbook_id: string;
  mitre_technique: string;
  success: boolean;
  actions_taken: string[];
  duration_ms: number;
  severity: string;
  timestamp: string;
}

interface PredictResult {
  flow_id: string;
  verdict: string;
  threat_type: string;
  confidence: number;
  severity: string;
  mitre_attack: string;
  ja3_fingerprint: string;
  processing_time_ms: number;
}

interface StixIndicator {
  id: string;
  type: string;
  value: string;
  name: string;
  confidence: number;
}

interface BiometricsResult {
  user_id: string;
  risk: number;
  status: string;
  avg_hold_ms?: number;
  avg_flight_ms?: number;
  samples: number;
}

interface EnsembleAndPlaybooksProps {
  models: ModelInfo[];
  playbookHistory: PlaybookRun[];
  onPlaybookExecuted: () => void;
}

const API_BASE = "http://127.0.0.1:5000";

export default function EnsembleAndPlaybooks({
  models,
  playbookHistory,
  onPlaybookExecuted,
}: EnsembleAndPlaybooksProps) {
  const [predictResult, setPredictResult] = useState<PredictResult | null>(null);
  const [predictMode, setPredictMode] = useState<"benign" | "ddos" | "c2">("ddos");
  const [cefLogs, setCefLogs] = useState<string[]>([]);
  const [loadingCef, setLoadingCef] = useState(false);
  const [stixIndicators, setStixIndicators] = useState<StixIndicator[]>([]);
  const [bioResult, setBioResult] = useState<BiometricsResult | null>(null);

  const runEnsembleTest = async () => {
    const baseVal =
      predictMode === "ddos" ? 12.5 : predictMode === "c2" ? 4.2 : 0.15;
    const features = Array.from({ length: 49 }, (_, i) =>
      Number((baseVal + ((i % 5) * 0.1)).toFixed(3))
    );
    const res = await fetch(`${API_BASE}/api/ngfw/predict`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        flow_id: `sim-${predictMode}-${Date.now() % 10000}`,
        features,
        tls_version: "TLS 1.3",
        cipher_suites: "1301-1302-1303",
      }),
    });
    const data: PredictResult = await res.json();
    setPredictResult(data);
    onPlaybookExecuted();
  };

  const triggerPlaybook = async (playbook: string) => {
    await fetch(`${API_BASE}/api/ngfw/playbooks/execute`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        playbook,
        threat_event: {
          src_ip: "10.0.40.15",
          dst_ip: "198.51.100.42",
          domain: "c2-node.example",
        },
      }),
    });
    onPlaybookExecuted();
  };

  const fetchCefLogs = async () => {
    setLoadingCef(true);
    try {
      const res = await fetch(`${API_BASE}/api/ngfw/siem/cef`);
      const data = await res.json();
      setCefLogs(data.cef_events || []);
    } finally {
      setLoadingCef(false);
    }
  };

  const importSampleStix = async () => {
    const sampleBundle = {
      type: "bundle",
      id: "bundle--sentinel-x-sample",
      objects: [
        {
          type: "indicator",
          id: `indicator--${Date.now()}`,
          name: "Known C2 Node IP",
          pattern: "[ipv4-addr:value = '198.51.100.42']",
          confidence: 92,
        },
        {
          type: "indicator",
          id: `indicator--${Date.now() + 1}`,
          name: "Malicious Phishing Domain",
          pattern: "[domain-name:value = 'c2-node.example']",
          confidence: 88,
        },
      ],
    };
    await fetch(`${API_BASE}/api/ngfw/stix/import`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(sampleBundle),
    });
    const res = await fetch(`${API_BASE}/api/ngfw/stix/indicators`);
    const data = await res.json();
    setStixIndicators(data.indicators || []);
    onPlaybookExecuted();
  };

  const testBiometrics = async (anomalous: boolean) => {
    const step = anomalous ? 0.02 : 0.14;
    const events = Array.from({ length: 6 }, (_, i) => ({
      key: "a",
      press_time: i * step,
      release_time: i * step + 0.015,
    }));
    const res = await fetch(`${API_BASE}/api/ngfw/biometrics/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ user_id: "admin", events }),
    });
    const data: BiometricsResult = await res.json();
    setBioResult(data);
  };

  return (
    <div className="space-y-6">
      {/* 5-Model AI/ML Ensemble */}
      <div className="bg-[#11151b] border border-[#45a29e]/20 rounded-2xl p-5">
        <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
          <div className="flex items-center gap-2">
            <Cpu className="w-5 h-5 text-[#66fcf1]" />
            <h3 className="text-sm font-bold text-[#66fcf1] uppercase tracking-wider">
              5-Model AI/ML Ensemble & JA3 TLS Inspection
            </h3>
          </div>
          <div className="flex items-center gap-2">
            <select
              value={predictMode}
              onChange={(e) =>
                setPredictMode(e.target.value as "benign" | "ddos" | "c2")
              }
              className="bg-[#1f2833] text-white text-xs px-2.5 py-1.5 rounded-lg border border-zinc-700"
            >
              <option value="benign">Simulate Benign Flow</option>
              <option value="c2">Simulate C2 Beaconing</option>
              <option value="ddos">Simulate DDoS Flood</option>
            </select>
            <button
              onClick={runEnsembleTest}
              className="flex items-center gap-1.5 text-xs font-bold bg-[#45a29e] hover:bg-[#66fcf1] text-[#0b0c10] px-3 py-1.5 rounded-lg transition-colors"
            >
              <Play className="w-3.5 h-3.5" />
              Run Ensemble
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
          {models.map((m) => (
            <div
              key={m.key}
              className="bg-[#1f2833]/40 border border-[#45a29e]/15 rounded-xl p-3"
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-bold text-white">{m.name}</span>
                <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-400">
                  {m.status}
                </span>
              </div>
              <div className="mt-2 space-y-1 text-[11px] text-zinc-400 font-mono">
                <div>Acc: {m.accuracy}</div>
                <div>Lat: {m.latency}</div>
                <div>Input: {m.features}</div>
              </div>
            </div>
          ))}
        </div>

        {predictResult && (
          <div className="mt-4 bg-[#0b0c10] border border-[#45a29e]/30 rounded-xl p-3 text-xs font-mono flex flex-wrap items-center justify-between gap-3">
            <div>
              <span className="text-zinc-400">Verdict: </span>
              <span
                className={
                  predictResult.verdict === "ALLOW"
                    ? "text-emerald-400 font-bold"
                    : "text-rose-400 font-bold"
                }
              >
                {predictResult.verdict}
              </span>
              <span className="text-zinc-400 ml-3">Class: </span>
              <span className="text-white">{predictResult.threat_type}</span>
              <span className="text-zinc-400 ml-3">MITRE: </span>
              <span className="text-[#66fcf1]">{predictResult.mitre_attack}</span>
            </div>
            <div className="text-zinc-400">
              JA3: <span className="text-zinc-200">{predictResult.ja3_fingerprint}</span>{" "}
              ({predictResult.processing_time_ms}ms)
            </div>
          </div>
        )}
      </div>

      {/* SOAR Playbooks & CEF SIEM */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-[#11151b] border border-[#45a29e]/20 rounded-2xl p-5">
          <div className="flex items-center gap-2 mb-4">
            <Zap className="w-5 h-5 text-amber-400" />
            <h3 className="text-sm font-bold text-[#66fcf1] uppercase tracking-wider">
              SOAR Automated Response Playbooks
            </h3>
          </div>
          <div className="flex flex-wrap gap-2 mb-4">
            <button
              onClick={() => triggerPlaybook("c2_block")}
              className="text-xs font-bold bg-rose-500/20 hover:bg-rose-500/30 text-rose-300 border border-rose-500/30 px-3 py-1.5 rounded-lg"
            >
              Execute C2 Block (PB-002)
            </button>
            <button
              onClick={() => triggerPlaybook("data_exfil")}
              className="text-xs font-bold bg-orange-500/20 hover:bg-orange-500/30 text-orange-300 border border-orange-500/30 px-3 py-1.5 rounded-lg"
            >
              Execute Data Exfil (PB-003)
            </button>
            <button
              onClick={() => triggerPlaybook("ransomware")}
              className="text-xs font-bold bg-amber-500/20 hover:bg-amber-500/30 text-amber-300 border border-amber-500/30 px-3 py-1.5 rounded-lg"
            >
              Execute Ransomware (PB-001)
            </button>
          </div>
          <div className="space-y-2 max-h-56 overflow-y-auto">
            {playbookHistory.length === 0 ? (
              <p className="text-xs text-zinc-500">
                No playbooks executed in this session.
              </p>
            ) : (
              playbookHistory.map((run, idx) => (
                <div
                  key={idx}
                  className="bg-[#0b0c10] border border-zinc-800 rounded-xl p-3 text-xs"
                >
                  <div className="flex items-center justify-between font-bold text-white">
                    <span>
                      {run.playbook} ({run.playbook_id})
                    </span>
                    <span className="font-mono text-[#66fcf1]">
                      {run.mitre_technique} • {run.duration_ms}ms
                    </span>
                  </div>
                  <div className="mt-1.5 flex flex-wrap gap-1.5">
                    {run.actions_taken.map((act, i) => (
                      <span
                        key={i}
                        className="text-[10px] font-mono bg-[#1f2833] text-zinc-300 px-2 py-0.5 rounded"
                      >
                        {act}
                      </span>
                    ))}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        <div className="bg-[#11151b] border border-[#45a29e]/20 rounded-2xl p-5 flex flex-col">
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center gap-2">
              <FileCode2 className="w-5 h-5 text-[#66fcf1]" />
              <h3 className="text-sm font-bold text-[#66fcf1] uppercase tracking-wider">
                SIEM CEF Event Stream
              </h3>
            </div>
            <button
              onClick={fetchCefLogs}
              className="text-xs font-bold bg-[#1f2833] hover:bg-[#45a29e] hover:text-[#0b0c10] text-[#66fcf1] border border-[#45a29e]/30 px-3 py-1.5 rounded-lg transition-colors"
            >
              {loadingCef ? "Loading..." : "Export CEF Preview"}
            </button>
          </div>
          <div className="bg-[#0b0c10] border border-zinc-800 rounded-xl p-3 flex-1 max-h-60 overflow-y-auto font-mono text-[11px] text-zinc-300 space-y-2">
            {cefLogs.length === 0 ? (
              <span className="text-zinc-500">
                Click &quot;Export CEF Preview&quot; to format recent Sentinel-X logs in Common Event Format (CEF).
              </span>
            ) : (
              cefLogs.map((line, i) => (
                <div key={i} className="break-all border-b border-zinc-900 pb-1.5">
                  {line}
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* STIX 2.1 Threat Intel & Behavioral Biometrics */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-[#11151b] border border-[#45a29e]/20 rounded-2xl p-5">
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center gap-2">
              <ShieldAlert className="w-5 h-5 text-[#66fcf1]" />
              <h3 className="text-sm font-bold text-[#66fcf1] uppercase tracking-wider">
                STIX 2.1 Threat Intelligence
              </h3>
            </div>
            <button
              onClick={importSampleStix}
              className="text-xs font-bold bg-[#1f2833] hover:bg-[#45a29e] hover:text-[#0b0c10] text-[#66fcf1] border border-[#45a29e]/30 px-3 py-1.5 rounded-lg transition-colors"
            >
              Import Sample STIX Bundle
            </button>
          </div>
          <div className="space-y-2 max-h-40 overflow-y-auto">
            {stixIndicators.length === 0 ? (
              <p className="text-xs text-zinc-500">
                No STIX 2.1 indicators imported yet.
              </p>
            ) : (
              stixIndicators.map((ind) => (
                <div
                  key={ind.id}
                  className="flex items-center justify-between bg-[#0b0c10] border border-zinc-800 rounded-lg px-3 py-2 text-xs font-mono"
                >
                  <span className="text-[#66fcf1] uppercase">{ind.type}</span>
                  <span className="text-white">{ind.value}</span>
                  <span className="text-zinc-400">{ind.confidence}%</span>
                </div>
              ))
            )}
          </div>
        </div>

        <div className="bg-[#11151b] border border-[#45a29e]/20 rounded-2xl p-5">
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center gap-2">
              <Fingerprint className="w-5 h-5 text-[#66fcf1]" />
              <h3 className="text-sm font-bold text-[#66fcf1] uppercase tracking-wider">
                Behavioral Biometrics Scoring
              </h3>
            </div>
            <div className="flex gap-2">
              <button
                onClick={() => testBiometrics(false)}
                className="text-xs font-bold bg-emerald-500/20 text-emerald-300 border border-emerald-500/30 px-2.5 py-1 rounded-lg"
              >
                Normal Typing
              </button>
              <button
                onClick={() => testBiometrics(true)}
                className="text-xs font-bold bg-rose-500/20 text-rose-300 border border-rose-500/30 px-2.5 py-1 rounded-lg"
              >
                Bot Injection
              </button>
            </div>
          </div>
          {bioResult ? (
            <div className="bg-[#0b0c10] border border-zinc-800 rounded-xl p-3 text-xs font-mono space-y-1">
              <div>
                Status:{" "}
                <span
                  className={
                    bioResult.status === "TRUSTED"
                      ? "text-emerald-400 font-bold"
                      : "text-rose-400 font-bold"
                  }
                >
                  {bioResult.status}
                </span>{" "}
                (Risk: {bioResult.risk})
              </div>
              <div className="text-zinc-400">
                Avg Hold: {bioResult.avg_hold_ms}ms • Avg Flight:{" "}
                {bioResult.avg_flight_ms}ms
              </div>
            </div>
          ) : (
            <p className="text-xs text-zinc-500">
              Test continuous authentication risk scoring against keystroke hold/flight timings.
            </p>
          )}
        </div>
      </div>
    </div>
  );
}
