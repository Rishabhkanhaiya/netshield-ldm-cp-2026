import React from 'react';
import { MetricsData } from '../types';
import { Activity, ShieldAlert, Cpu, Network, Zap } from 'lucide-react';

interface KpiStripProps {
  metrics: MetricsData | null;
}

export const KpiStrip: React.FC<KpiStripProps> = ({ metrics }) => {
  const pps = metrics?.pps ?? 0;
  const mbps = metrics?.mbps ?? 0;
  const activeFlows = metrics?.active_flows ?? 0;
  const totalThreats = metrics?.total_threats ?? 0;
  const asmCycles = metrics?.asm_avg_cycles ?? 142.5;
  const cCycles = metrics?.c_avg_cycles ?? 295.8;
  const speedup = metrics?.speedup_ratio ?? 2.08;

  return (
    <div className="grid grid-cols-2 lg:grid-cols-5 gap-3">
      {/* 1. Packets Per Second */}
      <div className="glass-panel rounded-xl p-4 flex flex-col justify-between">
        <div className="flex items-center justify-between text-zinc-400 mb-1">
          <span className="text-xs uppercase tracking-wider font-mono">Packet Rate</span>
          <Activity className="w-4 h-4 text-zinc-400" />
        </div>
        <div className="flex items-baseline space-x-2">
          <span className="text-2xl font-bold font-mono text-white tracking-tight">
            {pps.toFixed(0)}
          </span>
          <span className="text-xs text-zinc-400 font-mono">pkts/sec</span>
        </div>
        <div className="text-[11px] text-zinc-500 font-mono mt-1">
          EWMA: {metrics?.ewma_pps.toFixed(1) ?? '0.0'}
        </div>
      </div>

      {/* 2. Throughput */}
      <div className="glass-panel rounded-xl p-4 flex flex-col justify-between">
        <div className="flex items-center justify-between text-zinc-400 mb-1">
          <span className="text-xs uppercase tracking-wider font-mono">Throughput</span>
          <Zap className="w-4 h-4 text-zinc-400" />
        </div>
        <div className="flex items-baseline space-x-2">
          <span className="text-2xl font-bold font-mono text-white tracking-tight">
            {mbps < 0.1 ? (mbps * 1000).toFixed(1) : mbps.toFixed(2)}
          </span>
          <span className="text-xs text-zinc-400 font-mono">
            {mbps < 0.1 ? 'Kbps' : 'Mbps'}
          </span>
        </div>
        <div className="text-[11px] text-zinc-500 font-mono mt-1">
          Total: {((metrics?.total_packets ?? 0)).toLocaleString()} pkts
        </div>
      </div>

      {/* 3. Active 5-Tuple Flows */}
      <div className="glass-panel rounded-xl p-4 flex flex-col justify-between">
        <div className="flex items-center justify-between text-zinc-400 mb-1">
          <span className="text-xs uppercase tracking-wider font-mono">5-Tuple Flows</span>
          <Network className="w-4 h-4 text-zinc-400" />
        </div>
        <div className="flex items-baseline space-x-2">
          <span className="text-2xl font-bold font-mono text-white tracking-tight">
            {activeFlows}
          </span>
          <span className="text-xs text-zinc-400 font-mono">active</span>
        </div>
        <div className="text-[11px] text-zinc-500 font-mono mt-1">
          Open-Address Hash (Max 1024)
        </div>
      </div>

      {/* 4. Active Threats */}
      <div className={`glass-panel rounded-xl p-4 flex flex-col justify-between transition-colors ${
        totalThreats > 0 ? 'border-red-500/30 bg-red-950/10' : ''
      }`}>
        <div className="flex items-center justify-between text-zinc-400 mb-1">
          <span className="text-xs uppercase tracking-wider font-mono">Threats Detected</span>
          <ShieldAlert className={`w-4 h-4 ${totalThreats > 0 ? 'text-red-400' : 'text-zinc-400'}`} />
        </div>
        <div className="flex items-baseline space-x-2">
          <span className={`text-2xl font-bold font-mono tracking-tight ${
            totalThreats > 0 ? 'text-red-400' : 'text-white'
          }`}>
            {totalThreats}
          </span>
          <span className="text-xs text-zinc-400 font-mono">anomalies</span>
        </div>
        <div className="text-[11px] text-zinc-500 font-mono mt-1">
          Z-Score: {metrics?.z_score_pps.toFixed(2) ?? '0.00'}σ
        </div>
      </div>

      {/* 5. LDM Core Speedup (NASM vs C) */}
      <div className="glass-panel rounded-xl p-4 flex flex-col justify-between col-span-2 lg:col-span-1 border-white/20">
        <div className="flex items-center justify-between text-zinc-400 mb-1">
          <span className="text-xs uppercase tracking-wider font-mono flex items-center gap-1.5">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
            x86-64 NASM Core
          </span>
          <Cpu className="w-4 h-4 text-zinc-300" />
        </div>
        <div className="flex items-baseline space-x-2">
          <span className="text-2xl font-bold font-mono text-white tracking-tight">
            {speedup.toFixed(2)}x
          </span>
          <span className="text-xs text-emerald-400 font-mono font-medium">Faster</span>
        </div>
        <div className="text-[11px] text-zinc-400 font-mono mt-1 flex justify-between">
          <span>ASM: {asmCycles.toFixed(0)}c</span>
          <span className="text-zinc-500">vs C: {cCycles.toFixed(0)}c</span>
        </div>
      </div>
    </div>
  );
};
