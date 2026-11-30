import React, { useState } from 'react';
import { Skull, Zap, Play, CheckCircle } from 'lucide-react';

interface AttackSimulatorBarProps {
  onInjectAttack: (attackType: string) => Promise<boolean>;
}

export const AttackSimulatorBar: React.FC<AttackSimulatorBarProps> = ({ onInjectAttack }) => {
  const [activeAttack, setActiveAttack] = useState<string | null>(null);
  const [lastInjected, setLastInjected] = useState<string | null>(null);

  const attacks = [
    { id: 'syn_flood', name: 'SYN Flood', desc: '45x TCP SYN packets from spoofed IPs', icon: Zap },
    { id: 'xmas_scan', name: 'Xmas Scan', desc: 'FIN+PSH+URG (0x29) hardware bitmask', icon: Skull },
    { id: 'null_scan', name: 'NULL Scan', desc: '0x00 Flags RFC 793 illegal probe', icon: Skull },
    { id: 'arp_spoof', name: 'ARP Spoof', desc: 'Gateway IP MAC cache poison reply', icon: Skull },
    { id: 'bad_checksum', name: 'Bad Checksum', desc: 'RFC 1071 corrupted 1\'s complement sum', icon: Skull },
    { id: 'udp_flood', name: 'UDP Flood', desc: '110x Volumetric DNS datagram burst', icon: Zap },
  ];

  const handleTrigger = async (id: string, name: string) => {
    setActiveAttack(id);
    const success = await onInjectAttack(id);
    if (success) {
      setLastInjected(name);
      setTimeout(() => setLastInjected(null), 3000);
    }
    setTimeout(() => setActiveAttack(null), 800);
  };

  return (
    <div className="glass-panel-elevated rounded-xl p-4 flex flex-col space-y-3 border-white/10">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
        <div className="flex items-center space-x-2">
          <Zap className="w-4 h-4 text-amber-400" />
          <h3 className="text-sm font-semibold tracking-wide uppercase font-mono text-zinc-100">
            Live Viva Demonstration & Attack Injection Bar
          </h3>
          <span className="text-[10px] bg-amber-400/10 text-amber-300 border border-amber-400/20 px-2 py-0.5 rounded font-mono">
            Interactive Testbed
          </span>
        </div>

        {lastInjected && (
          <div className="flex items-center space-x-1.5 text-xs text-emerald-400 font-mono animate-fade-in">
            <CheckCircle className="w-3.5 h-3.5" />
            <span>Injected: {lastInjected}!</span>
          </div>
        )}
      </div>

      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2">
        {attacks.map((atk) => {
          const isLoading = activeAttack === atk.id;
          return (
            <button
              key={atk.id}
              onClick={() => handleTrigger(atk.id, atk.name)}
              disabled={isLoading}
              className={`p-2.5 rounded-lg border text-left flex flex-col justify-between transition-all group ${
                isLoading
                  ? 'bg-amber-500/20 border-amber-400 text-white scale-95'
                  : 'bg-zinc-900/80 hover:bg-zinc-800/90 border-zinc-800 hover:border-zinc-700 text-zinc-300'
              }`}
            >
              <div className="flex items-center justify-between mb-1">
                <span className="font-mono font-semibold text-xs text-zinc-200 group-hover:text-white">
                  {atk.name}
                </span>
                <Play className="w-3 h-3 text-zinc-500 group-hover:text-amber-400 transition-colors" />
              </div>
              <p className="text-[10px] text-zinc-500 leading-tight">
                {atk.desc}
              </p>
            </button>
          );
        })}
      </div>
    </div>
  );
};
