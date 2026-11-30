import React, { useState, useEffect, useRef } from 'react';
import { MetricsData, AlertEvent, PacketSample } from './types';
import { KpiStrip } from './components/KpiStrip';
import { TrafficChart } from './components/TrafficChart';
import { BitInspector } from './components/BitInspector';
import { AlertFeed } from './components/AlertFeed';
import { AttackSimulatorBar } from './components/AttackSimulatorBar';
import { Shield, Radio } from 'lucide-react';

const API_BASE = 'http://localhost:8000';
const WS_URL = 'ws://localhost:8000/ws/telemetry';

export const App: React.FC = () => {
  const [metrics, setMetrics] = useState<MetricsData | null>(null);
  const [metricsHistory, setMetricsHistory] = useState<MetricsData[]>([]);
  const [alerts, setAlerts] = useState<AlertEvent[]>([]);
  const [packets, setPackets] = useState<PacketSample[]>([]);
  const [wsConnected, setWsConnected] = useState<boolean>(false);
  const [captureMode, setCaptureMode] = useState<'simulate' | 'live'>('simulate');
  const [selectedInterface] = useState<string>('\\Device\\NPF_Loopback');
  const [statusMessage, setStatusMessage] = useState<string>('');

  const wsRef = useRef<WebSocket | null>(null);

  useEffect(() => {
    let reconnectTimeout: ReturnType<typeof setTimeout>;

    const connectWs = () => {
      try {
        const ws = new WebSocket(WS_URL);
        wsRef.current = ws;

        ws.onopen = () => {
          setWsConnected(true);
        };

        ws.onmessage = (event) => {
          try {
            const data = JSON.parse(event.data);
            if (data.type === 'init_snapshot') {
              if (data.metrics) setMetrics(data.metrics);
              if (data.metrics_history) setMetricsHistory(data.metrics_history);
              if (data.recent_alerts) setAlerts(data.recent_alerts);
              if (data.recent_packets) setPackets(data.recent_packets);
            } else if (data.type === 'metrics') {
              setMetrics(data);
              setMetricsHistory(prev => [...prev.slice(-60), data]);
            } else if (data.type === 'alert') {
              setAlerts(prev => [data, ...prev.slice(0, 99)]);
            } else if (data.type === 'packet_sample') {
              setPackets(prev => [data, ...prev.slice(0, 24)]);
            }
          } catch (e) {
            console.error('Error parsing WS message:', e);
          }
        };

        ws.onclose = () => {
          setWsConnected(false);
          reconnectTimeout = setTimeout(connectWs, 2000);
        };

        ws.onerror = () => {
          ws.close();
        };
      } catch (e) {
        reconnectTimeout = setTimeout(connectWs, 2000);
      }
    };

    connectWs();

    return () => {
      if (wsRef.current) wsRef.current.close();
      clearTimeout(reconnectTimeout);
    };
  }, []);

  const handleInjectAttack = async (attackType: string): Promise<boolean> => {
    try {
      const res = await fetch(`${API_BASE}/api/simulate/attack`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ attack: attackType }),
      });
      return res.ok;
    } catch (e) {
      console.error('Attack injection failed:', e);
      return false;
    }
  };

  const handleExportPcap = () => {
    window.open(`${API_BASE}/api/export/pcap`, '_blank');
  };

  const handleBlockIp = async (ip: string) => {
    try {
      const res = await fetch(`${API_BASE}/api/mitigate/block`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip, dry_run: true }),
      });
      if (res.ok) {
        setStatusMessage(`Dry-run rule applied for ${ip}`);
        setTimeout(() => setStatusMessage(''), 4000);
      }
    } catch (e) {
      console.error('Block IP failed:', e);
    }
  };

  const handleSwitchMode = async (mode: 'simulate' | 'live') => {
    try {
      const res = await fetch(`${API_BASE}/api/mode`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode, interface: mode === 'live' ? selectedInterface : null }),
      });
      if (res.ok) {
        setCaptureMode(mode);
        setStatusMessage(`Switched mode to ${mode.toUpperCase()}`);
        setTimeout(() => setStatusMessage(''), 3000);
      }
    } catch (e) {
      console.error('Switch mode failed:', e);
    }
  };

  return (
    <div className="min-h-screen bg-obsidian-950 text-zinc-100 flex flex-col font-sans">
      {/* Top Monochrome Bar */}
      <header className="border-b border-white/10 bg-obsidian-900/80 backdrop-blur-md sticky top-0 z-50">
        <div className="max-w-7xl mx-auto px-4 py-3 flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div className="flex items-center space-x-3">
            <div className="w-9 h-9 rounded-lg bg-zinc-100 text-zinc-950 flex items-center justify-center font-bold shadow-md">
              <Shield className="w-5 h-5 text-zinc-950" />
            </div>
            <div>
              <div className="flex items-center space-x-2">
                <h1 className="text-base font-bold tracking-tight text-white font-mono">
                  NETSHIELD
                </h1>
                <span className="text-[10px] font-mono uppercase bg-zinc-800 text-zinc-300 border border-zinc-700 px-2 py-0.5 rounded">
                  LDM v2.4
                </span>
                <span className="text-[10px] font-mono uppercase bg-zinc-800/80 text-emerald-400 border border-emerald-500/30 px-2 py-0.5 rounded flex items-center gap-1">
                  <span className="w-1.5 h-1.5 rounded-full bg-emerald-400"></span>
                  x86-64 NASM Win64
                </span>
              </div>
              <p className="text-xs text-zinc-400 font-mono">
                Hardware-Level Real-Time Packet Sniffer & Microprocessor Anomaly Engine
              </p>
            </div>
          </div>

          {/* Right Actions & Status */}
          <div className="flex items-center space-x-3 text-xs font-mono">
            {/* Mode Selector */}
            <div className="flex items-center bg-zinc-900 rounded-lg border border-zinc-800 p-0.5">
              <button
                onClick={() => handleSwitchMode('simulate')}
                className={`px-2.5 py-1 rounded transition-colors ${
                  captureMode === 'simulate'
                    ? 'bg-zinc-700 text-white font-medium shadow-sm'
                    : 'text-zinc-400 hover:text-zinc-200'
                }`}
              >
                Simulator Bus
              </button>
              <button
                onClick={() => handleSwitchMode('live')}
                className={`px-2.5 py-1 rounded transition-colors ${
                  captureMode === 'live'
                    ? 'bg-zinc-700 text-white font-medium shadow-sm'
                    : 'text-zinc-400 hover:text-zinc-200'
                }`}
              >
                Live Promiscuous
              </button>
            </div>

            {/* Connection Status */}
            <div className={`flex items-center space-x-1.5 px-2.5 py-1 rounded-md border ${
              wsConnected
                ? 'bg-emerald-950/30 border-emerald-500/30 text-emerald-400'
                : 'bg-red-950/30 border-red-500/30 text-red-400'
            }`}>
              <Radio className={`w-3.5 h-3.5 ${wsConnected ? 'animate-pulse' : ''}`} />
              <span>{wsConnected ? 'ONLINE (WS STREAM)' : 'OFFLINE'}</span>
            </div>
          </div>
        </div>

        {statusMessage && (
          <div className="bg-zinc-800 text-zinc-200 text-xs font-mono py-1 px-4 text-center border-t border-zinc-700">
            {statusMessage}
          </div>
        )}
      </header>

      {/* Main Content Dashboard */}
      <main className="flex-1 max-w-7xl mx-auto px-4 py-6 w-full space-y-5">
        {/* 1. Attack Simulator Bar (Essential for Live Viva Demos) */}
        <AttackSimulatorBar onInjectAttack={handleInjectAttack} />

        {/* 2. Top KPI Strip (PPS, Mbps, 5-Tuple Flows, Threats, ASM vs C Speedup) */}
        <KpiStrip metrics={metrics} />

        {/* 3. Middle Grid: Traffic & EWMA Chart + Bit-Level Inspector */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-6 flex flex-col space-y-5">
            <TrafficChart history={metricsHistory} currentMetrics={metrics} />
            <AlertFeed
              alerts={alerts}
              onExportPcap={handleExportPcap}
              onBlockIp={handleBlockIp}
            />
          </div>

          <div className="lg:col-span-6">
            <BitInspector packets={packets} />
          </div>
        </div>
      </main>

      {/* Footer */}
      <footer className="border-t border-white/5 py-4 text-center text-xs text-zinc-500 font-mono">
        NetShield LDM Project • Logic Design & Microprocessors Engineering • Real x86-64 NASM Assembly + C11 Core
      </footer>
    </div>
  );
};

export default App;
