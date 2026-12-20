"use client";

import { useState } from "react";
import { Plus, Trash2, ShieldCheck } from "lucide-react";

export interface Segment {
  name: string;
  cidr: string;
  trust: number;
  hosts: number;
}

export interface MicroPolicy {
  id: string;
  name: string;
  source: string;
  destination: string;
  protocol: string;
  ports: string;
  action: string;
  enabled: boolean;
  priority: number;
}

interface MicroSegmentationPanelProps {
  segments: Segment[];
  policies: MicroPolicy[];
  onRefresh: () => void;
}

const API_BASE = "http://127.0.0.1:5000";

export default function MicroSegmentationPanel({
  segments,
  policies,
  onRefresh,
}: MicroSegmentationPanelProps) {
  const [showAdd, setShowAdd] = useState(false);
  const [form, setForm] = useState({
    name: "",
    source: "Guest (10.0.50.0/24)",
    destination: "Database (10.0.20.0/24)",
    protocol: "TCP",
    ports: "5432",
    action: "DENY",
    priority: 150,
  });

  const togglePolicy = async (id: string) => {
    await fetch(`${API_BASE}/api/ngfw/policies`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id }),
    });
    onRefresh();
  };

  const deletePolicy = async (id: string) => {
    await fetch(`${API_BASE}/api/ngfw/policies`, {
      method: "DELETE",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id }),
    });
    onRefresh();
  };

  const addPolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!form.name.trim()) return;
    await fetch(`${API_BASE}/api/ngfw/policies`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(form),
    });
    setForm({ ...form, name: "" });
    setShowAdd(false);
    onRefresh();
  };

  const actionBadge = (action: string) => {
    if (action === "ALLOW")
      return "bg-emerald-500/15 text-emerald-400 border-emerald-500/30";
    if (action === "RATE_LIMIT")
      return "bg-sky-500/15 text-sky-400 border-sky-500/30";
    return "bg-rose-500/15 text-rose-400 border-rose-500/30";
  };

  return (
    <div className="bg-[#11151b] border border-[#45a29e]/20 rounded-2xl p-5 space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <ShieldCheck className="w-5 h-5 text-[#66fcf1]" />
          <h3 className="text-sm font-bold text-[#66fcf1] uppercase tracking-wider">
            Zero Trust 6-Zone Micro-Segmentation
          </h3>
        </div>
        <button
          onClick={() => setShowAdd(!showAdd)}
          className="flex items-center gap-1.5 text-xs font-bold bg-[#45a29e] hover:bg-[#66fcf1] text-[#0b0c10] px-3 py-1.5 rounded-lg transition-colors"
        >
          <Plus className="w-3.5 h-3.5" />
          Add Policy
        </button>
      </div>

      {/* 6-Zone Segments */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
        {segments.map((seg) => (
          <div
            key={seg.name}
            className="bg-[#1f2833]/40 border border-[#45a29e]/15 rounded-xl p-3"
          >
            <div className="flex items-center justify-between">
              <span className="text-xs font-bold text-white">{seg.name}</span>
              <span
                className={`text-[10px] font-mono px-1.5 py-0.5 rounded ${
                  seg.trust >= 0.7
                    ? "bg-emerald-500/15 text-emerald-400"
                    : seg.trust > 0.3
                    ? "bg-amber-500/15 text-amber-400"
                    : "bg-rose-500/15 text-rose-400"
                }`}
              >
                {Math.round(seg.trust * 100)}%
              </span>
            </div>
            <div className="text-[11px] font-mono text-zinc-400 mt-1">
              {seg.cidr}
            </div>
            <div className="text-[10px] text-zinc-500 mt-0.5">
              {seg.hosts} hosts
            </div>
          </div>
        ))}
      </div>

      {/* Add Policy Form */}
      {showAdd && (
        <form
          onSubmit={addPolicy}
          className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 bg-[#0b0c10] p-4 rounded-xl border border-[#45a29e]/30"
        >
          <input
            type="text"
            placeholder="Policy Name (e.g. Block IoT SSH)"
            value={form.name}
            onChange={(e) => setForm({ ...form, name: e.target.value })}
            className="bg-[#1f2833] text-white text-xs px-3 py-2 rounded-lg border border-zinc-700 focus:outline-none focus:border-[#66fcf1]"
            required
          />
          <input
            type="text"
            placeholder="Source"
            value={form.source}
            onChange={(e) => setForm({ ...form, source: e.target.value })}
            className="bg-[#1f2833] text-white text-xs px-3 py-2 rounded-lg border border-zinc-700 focus:outline-none focus:border-[#66fcf1]"
          />
          <input
            type="text"
            placeholder="Destination"
            value={form.destination}
            onChange={(e) => setForm({ ...form, destination: e.target.value })}
            className="bg-[#1f2833] text-white text-xs px-3 py-2 rounded-lg border border-zinc-700 focus:outline-none focus:border-[#66fcf1]"
          />
          <div className="flex gap-2">
            <select
              value={form.action}
              onChange={(e) => setForm({ ...form, action: e.target.value })}
              className="bg-[#1f2833] text-white text-xs px-2 py-2 rounded-lg border border-zinc-700 flex-1"
            >
              <option value="DENY">DENY</option>
              <option value="ALLOW">ALLOW</option>
              <option value="RATE_LIMIT">RATE_LIMIT</option>
            </select>
            <button
              type="submit"
              className="bg-[#66fcf1] text-[#0b0c10] text-xs font-bold px-4 py-2 rounded-lg"
            >
              Save
            </button>
          </div>
        </form>
      )}

      {/* Policy Table */}
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead>
            <tr className="border-b border-zinc-800 text-zinc-400 uppercase text-[10px]">
              <th className="py-2 px-2">Prio</th>
              <th className="py-2 px-2">Name</th>
              <th className="py-2 px-2">Source</th>
              <th className="py-2 px-2">Destination</th>
              <th className="py-2 px-2">Proto / Ports</th>
              <th className="py-2 px-2">Action</th>
              <th className="py-2 px-2 text-right">Controls</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-zinc-800/60">
            {policies.map((p) => (
              <tr
                key={p.id}
                className={`transition-opacity ${
                  p.enabled ? "opacity-100" : "opacity-40"
                }`}
              >
                <td className="py-2.5 px-2 font-mono text-zinc-500">
                  {p.priority}
                </td>
                <td className="py-2.5 px-2 font-semibold text-white">
                  {p.name}
                </td>
                <td className="py-2.5 px-2 font-mono text-zinc-300">
                  {p.source}
                </td>
                <td className="py-2.5 px-2 font-mono text-zinc-300">
                  {p.destination}
                </td>
                <td className="py-2.5 px-2 font-mono text-zinc-400">
                  {p.protocol} ({p.ports})
                </td>
                <td className="py-2.5 px-2">
                  <span
                    className={`px-2 py-0.5 rounded border text-[10px] font-bold ${actionBadge(
                      p.action
                    )}`}
                  >
                    {p.action}
                  </span>
                </td>
                <td className="py-2.5 px-2 text-right space-x-2">
                  <button
                    onClick={() => togglePolicy(p.id)}
                    className={`px-2 py-1 rounded text-[10px] font-bold ${
                      p.enabled
                        ? "bg-emerald-500/20 text-emerald-400"
                        : "bg-zinc-700 text-zinc-300"
                    }`}
                  >
                    {p.enabled ? "ON" : "OFF"}
                  </button>
                  <button
                    onClick={() => deletePolicy(p.id)}
                    className="text-zinc-500 hover:text-rose-400 align-middle"
                    title="Delete policy"
                  >
                    <Trash2 className="w-3.5 h-3.5 inline" />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
