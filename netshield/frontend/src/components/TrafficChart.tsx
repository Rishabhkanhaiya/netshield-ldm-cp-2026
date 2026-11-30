import React, { useMemo } from 'react';
import { MetricsData } from '../types';

interface TrafficChartProps {
  history: MetricsData[];
  currentMetrics: MetricsData | null;
}

export const TrafficChart: React.FC<TrafficChartProps> = ({ history, currentMetrics }) => {
  const chartData = useMemo(() => {
    if (history.length === 0) {
      return Array.from({ length: 30 }, (_, i) => ({
        pps: 45 + Math.sin(i / 2) * 8,
        ewma: 45,
        z: 0.5
      }));
    }
    return history.slice(-40).map(m => ({
      pps: m.pps,
      ewma: m.ewma_pps,
      z: m.z_score_pps
    }));
  }, [history]);

  // Compute scale boundaries
  const maxPps = Math.max(120, ...chartData.map(d => Math.max(d.pps, d.ewma)));
  const height = 180;
  const width = 600;
  const padding = { top: 20, right: 30, bottom: 25, left: 45 };

  const innerWidth = width - padding.left - padding.right;
  const innerHeight = height - padding.top - padding.bottom;

  const points = chartData.map((d, i) => {
    const x = padding.left + (i / (chartData.length - 1 || 1)) * innerWidth;
    const y = padding.top + innerHeight - (d.pps / maxPps) * innerHeight;
    const yEwma = padding.top + innerHeight - (d.ewma / maxPps) * innerHeight;
    return { x, y, yEwma, z: d.z, pps: d.pps };
  });

  const ppsPath = points.reduce((acc, p, i) => {
    return `${acc} ${i === 0 ? 'M' : 'L'} ${p.x.toFixed(1)},${p.y.toFixed(1)}`;
  }, '');

  const ewmaPath = points.reduce((acc, p, i) => {
    return `${acc} ${i === 0 ? 'M' : 'L'} ${p.x.toFixed(1)},${p.yEwma.toFixed(1)}`;
  }, '');

  const areaPath = points.length > 0
    ? `${ppsPath} L ${points[points.length - 1].x.toFixed(1)},${(padding.top + innerHeight).toFixed(1)} L ${points[0].x.toFixed(1)},${(padding.top + innerHeight).toFixed(1)} Z`
    : '';

  const zScore = currentMetrics?.z_score_pps ?? 0;
  const isSurge = Math.abs(zScore) >= 3.0;

  return (
    <div className="glass-panel rounded-xl p-5 flex flex-col justify-between">
      <div className="flex items-center justify-between mb-3">
        <div>
          <h3 className="text-sm font-semibold tracking-wide uppercase font-mono text-zinc-300">
            Real-Time Traffic & EWMA Z-Score
          </h3>
          <p className="text-xs text-zinc-500 font-mono">
            Sliding window (250ms ticks) with anomaly spike detection
          </p>
        </div>

        <div className="flex items-center space-x-4 text-xs font-mono">
          <div className="flex items-center space-x-1.5">
            <span className="w-2.5 h-0.5 bg-white inline-block"></span>
            <span className="text-zinc-300">Live PPS</span>
          </div>
          <div className="flex items-center space-x-1.5">
            <span className="w-2.5 h-0.5 bg-zinc-500 inline-block border-dashed border-b border-zinc-500"></span>
            <span className="text-zinc-400">EWMA (α=0.20)</span>
          </div>
          <div className={`px-2 py-0.5 rounded border text-[11px] font-mono ${
            isSurge
              ? 'bg-red-950/40 text-red-400 border-red-500/40 animate-pulse'
              : 'bg-zinc-900 text-zinc-400 border-zinc-700/50'
          }`}>
            Z: {zScore > 0 ? `+${zScore.toFixed(2)}` : zScore.toFixed(2)}σ
          </div>
        </div>
      </div>

      <div className="relative w-full h-[190px]">
        <svg viewBox={`0 0 ${width} ${height}`} className="w-full h-full overflow-visible">
          <defs>
            <linearGradient id="ppsGradient" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#ffffff" stopOpacity="0.18" />
              <stop offset="100%" stopColor="#ffffff" stopOpacity="0.00" />
            </linearGradient>
          </defs>

          {/* Grid lines */}
          {[0, 0.25, 0.5, 0.75, 1].map((ratio) => {
            const y = padding.top + innerHeight * (1 - ratio);
            const val = (ratio * maxPps).toFixed(0);
            return (
              <g key={ratio}>
                <line
                  x1={padding.left}
                  y1={y}
                  x2={width - padding.right}
                  y2={y}
                  stroke="rgba(255, 255, 255, 0.06)"
                  strokeDasharray="3 3"
                />
                <text
                  x={padding.left - 8}
                  y={y + 3}
                  textAnchor="end"
                  className="text-[10px] fill-zinc-500 font-mono"
                >
                  {val}
                </text>
              </g>
            );
          })}

          {/* Area fill */}
          {areaPath && (
            <path d={areaPath} fill="url(#ppsGradient)" />
          )}

          {/* EWMA baseline curve */}
          {ewmaPath && (
            <path
              d={ewmaPath}
              fill="none"
              stroke="#71717a"
              strokeWidth="1.5"
              strokeDasharray="4 3"
            />
          )}

          {/* PPS live curve */}
          {ppsPath && (
            <path
              d={ppsPath}
              fill="none"
              stroke="#ffffff"
              strokeWidth="2"
            />
          )}

          {/* Peak / anomaly dots */}
          {points.map((p, i) => {
            if (p.z >= 2.8) {
              return (
                <circle
                  key={i}
                  cx={p.x}
                  cy={p.y}
                  r="3.5"
                  className="fill-red-400 stroke-red-950 stroke-2"
                />
              );
            }
            return null;
          })}
        </svg>
      </div>
    </div>
  );
};
