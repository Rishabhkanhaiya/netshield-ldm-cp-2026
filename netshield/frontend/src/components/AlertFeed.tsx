import React, { useState } from 'react';
import { AlertEvent } from '../types';
import { ShieldAlert, Download, Ban, Check } from 'lucide-react';

interface AlertFeedProps {
  alerts: AlertEvent[];
  onExportPcap: () => void;
  onBlockIp: (ip: string) => Promise<void>;
}

export const AlertFeed: React.FC<AlertFeedProps> = ({ alerts, onExportPcap, onBlockIp }) => {
  const [filter, setFilter] = useState<string>('ALL');
  const [blockedSet, setBlockedSet] = useState<Set<string>>(new Set());
  const [blockingIp, setBlockingIp] = useState<string | null>(null);

  const filteredAlerts = alerts.filter(a => {
    if (filter === 'ALL') return true;
    if (filter === 'CRITICAL') return a.severity === 'CRITICAL';
    if (filter === 'HIGH') return a.severity === 'HIGH';
    if (filter === 'SCANS') return a.attack.includes('SCAN');
    if (filter === 'FLOODS') return a.attack.includes('FLOOD');
    return true;
  });

  const handleBlock = async (ip: string) => {
    setBlockingIp(ip);
    await onBlockIp(ip);
    setBlockedSet(prev => new Set(prev).add(ip));
    setBlockingIp(null);
  };

  return (
    <div className="glass-panel rounded-xl p-5 flex flex-col space-y-4">
      {/* Header and Controls */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between pb-3 border-b border-white/5 gap-2">
        <div className="flex items-center space-x-2">
          <ShieldAlert className="w-4 h-4 text-red-400" />
          <h3 className="text-sm font-semibold tracking-wide uppercase font-mono text-zinc-200">
            Threat & Anomaly Detection Feed
          </h3>
          <span className="text-xs bg-zinc-800 text-zinc-300 px-2 py-0.5 rounded-full font-mono">
            {alerts.length}
          </span>
        </div>

        <div className="flex items-center space-x-2">
          {/* Filter Pills */}
          <div className="flex bg-zinc-900 p-0.5 rounded-lg border border-zinc-800 text-xs font-mono">
            {['ALL', 'CRITICAL', 'HIGH', 'SCANS', 'FLOODS'].map((f) => (
              <button
                key={f}
                onClick={() => setFilter(f)}
                className={`px-2 py-1 rounded transition-colors ${
                  filter === f
                    ? 'bg-zinc-700 text-white font-medium'
                    : 'text-zinc-400 hover:text-zinc-200'
                }`}
              >
                {f}
              </button>
            ))}
          </div>

          {/* Export PCAP Button */}
          <button
            onClick={onExportPcap}
            className="flex items-center space-x-1.5 px-3 py-1.5 text-xs font-mono font-medium rounded-lg bg-zinc-800 hover:bg-zinc-700 text-zinc-200 border border-zinc-700 transition-colors"
            title="Download Wireshark-compatible anomalous packet stream"
          >
            <Download className="w-3.5 h-3.5 text-zinc-300" />
            <span>Export PCAP</span>
          </button>
        </div>
      </div>

      {/* Alert List */}
      <div className="space-y-2 max-h-[360px] overflow-y-auto pr-1">
        {filteredAlerts.length === 0 ? (
          <div className="text-center py-12 text-zinc-500 font-mono text-xs">
            No threats detected in this filter window. Traffic nominal.
          </div>
        ) : (
          filteredAlerts.map((alert, idx) => {
            const isBlocked = blockedSet.has(alert.src_ip);
            const isSeverityCritical = alert.severity === 'CRITICAL';
            const isSeverityHigh = alert.severity === 'HIGH';

            return (
              <div
                key={idx}
                className={`p-3 rounded-lg border transition-all flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs font-mono ${
                  isSeverityCritical
                    ? 'bg-red-950/20 border-red-500/30 text-red-200'
                    : isSeverityHigh
                    ? 'bg-amber-950/20 border-amber-500/30 text-amber-200'
                    : 'bg-zinc-900/60 border-zinc-800 text-zinc-300'
                }`}
              >
                <div className="space-y-1">
                  <div className="flex items-center space-x-2">
                    <span
                      className={`px-1.5 py-0.5 rounded text-[10px] font-bold tracking-wider uppercase ${
                        isSeverityCritical
                          ? 'bg-red-500/20 text-red-400 border border-red-500/30'
                          : isSeverityHigh
                          ? 'bg-amber-500/20 text-amber-400 border border-amber-500/30'
                          : 'bg-zinc-800 text-zinc-400'
                      }`}
                    >
                      {alert.severity}
                    </span>
                    <span className="font-bold text-white tracking-wide">
                      {alert.attack}
                    </span>
                    <span className="text-zinc-500 text-[11px]">
                      {new Date(alert.timestamp_ms).toLocaleTimeString()}
                    </span>
                  </div>

                  <p className="text-xs text-zinc-300 font-sans">
                    {alert.description}
                  </p>

                  <div className="text-[11px] text-zinc-400 flex items-center space-x-3">
                    <span>Src: <strong className="text-zinc-200">{alert.src_ip}:{alert.src_port}</strong></span>
                    <span>→ Dst: <strong className="text-zinc-200">{alert.dst_ip}:{alert.dst_port}</strong></span>
                  </div>
                </div>

                <div className="flex items-center sm:self-center">
                  {alert.src_ip && alert.src_ip !== '0.0.0.0' && (
                    <button
                      onClick={() => handleBlock(alert.src_ip)}
                      disabled={isBlocked || blockingIp === alert.src_ip}
                      className={`flex items-center space-x-1 px-2.5 py-1 text-xs rounded border transition-colors ${
                        isBlocked
                          ? 'bg-emerald-950/40 text-emerald-400 border-emerald-500/30 cursor-default'
                          : 'bg-zinc-800 hover:bg-red-950/40 text-zinc-300 hover:text-red-300 border-zinc-700 hover:border-red-500/30'
                      }`}
                    >
                      {isBlocked ? (
                        <>
                          <Check className="w-3.5 h-3.5 text-emerald-400" />
                          <span>Blocked (Dry-Run)</span>
                        </>
                      ) : (
                        <>
                          <Ban className="w-3.5 h-3.5 text-zinc-400" />
                          <span>{blockingIp === alert.src_ip ? 'Applying...' : 'Block IP'}</span>
                        </>
                      )}
                    </button>
                  )}
                </div>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
};
