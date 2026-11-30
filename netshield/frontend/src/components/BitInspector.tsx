import React, { useState } from 'react';
import { PacketSample } from '../types';
import { Cpu, CheckCircle2, XCircle, Binary, Terminal } from 'lucide-react';

interface BitInspectorProps {
  packets: PacketSample[];
}

export const BitInspector: React.FC<BitInspectorProps> = ({ packets }) => {
  const [selectedIndex, setSelectedIndex] = useState<number>(0);
  const currentPacket: PacketSample | undefined = packets[selectedIndex] || packets[0];

  if (!currentPacket) {
    return (
      <div className="glass-panel rounded-xl p-6 text-center text-zinc-500 font-mono text-sm">
        Waiting for packet stream from x86-64 NASM Engine...
      </div>
    );
  }

  const rawFlags = currentPacket.flags ?? 0;
  const flagBits = [
    { name: 'URG', bit: 5, mask: '0x20', val: (rawFlags & 0x20) !== 0 ? 1 : 0, desc: 'Urgent Pointer field significant' },
    { name: 'ACK', bit: 4, mask: '0x10', val: (rawFlags & 0x10) !== 0 ? 1 : 0, desc: 'Acknowledgment field significant' },
    { name: 'PSH', bit: 3, mask: '0x08', val: (rawFlags & 0x08) !== 0 ? 1 : 0, desc: 'Push Function' },
    { name: 'RST', bit: 2, mask: '0x04', val: (rawFlags & 0x04) !== 0 ? 1 : 0, desc: 'Reset the connection' },
    { name: 'SYN', bit: 1, mask: '0x02', val: (rawFlags & 0x02) !== 0 ? 1 : 0, desc: 'Synchronize sequence numbers' },
    { name: 'FIN', bit: 0, mask: '0x01', val: (rawFlags & 0x01) !== 0 ? 1 : 0, desc: 'No more data from sender' },
  ];

  return (
    <div className="glass-panel rounded-xl p-5 flex flex-col space-y-4">
      {/* Panel Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between pb-3 border-b border-white/5 gap-2">
        <div className="flex items-center space-x-2">
          <Binary className="w-4 h-4 text-zinc-300" />
          <h3 className="text-sm font-semibold tracking-wide uppercase font-mono text-zinc-200">
            LDM Bit-Level Inspector (x86-64 Register Dissection)
          </h3>
        </div>

        <div className="flex items-center space-x-2">
          <span className="text-xs text-zinc-400 font-mono">Stream Feed:</span>
          <div className="flex space-x-1 max-w-[280px] overflow-x-auto py-1">
            {packets.slice(0, 8).map((p, idx) => (
              <button
                key={idx}
                onClick={() => setSelectedIndex(idx)}
                className={`px-2 py-0.5 text-[11px] font-mono rounded border transition-colors ${
                  idx === selectedIndex
                    ? 'bg-white text-zinc-950 font-bold border-white'
                    : 'bg-zinc-900/80 text-zinc-400 border-zinc-800 hover:border-zinc-700'
                }`}
              >
                #{idx + 1} {p.proto}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* 1. Header Overview & CPU Cycle Metric */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3 bg-zinc-950/60 p-3 rounded-lg border border-white/5 font-mono text-xs">
        <div>
          <span className="text-zinc-500 block text-[10px] uppercase">5-Tuple L4 Endpoint</span>
          <span className="text-zinc-200 font-semibold">{currentPacket.src_ip}:{currentPacket.src_port}</span>
          <span className="text-zinc-500 block">→ {currentPacket.dst_ip}:{currentPacket.dst_port}</span>
        </div>
        <div>
          <span className="text-zinc-500 block text-[10px] uppercase">Protocol & Length</span>
          <span className="text-zinc-200 font-semibold">{currentPacket.proto} (Frame: {currentPacket.len}B)</span>
          <span className="text-zinc-500 block">Payload: {currentPacket.payload_len} bytes</span>
        </div>
        <div>
          <span className="text-zinc-500 block text-[10px] uppercase">RFC 1071 Checksum</span>
          <div className="flex items-center space-x-1.5 mt-0.5">
            {currentPacket.checksum_valid ? (
              <>
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                <span className="text-emerald-400 font-semibold">VALID (0x{currentPacket.checksum.toString(16).toUpperCase()})</span>
              </>
            ) : (
              <>
                <XCircle className="w-3.5 h-3.5 text-red-400" />
                <span className="text-red-400 font-semibold">SPOOFED (0x{currentPacket.checksum.toString(16).toUpperCase()})</span>
              </>
            )}
          </div>
          <span className="text-[10px] text-zinc-500">1's comp carry folding: EAX=0</span>
        </div>
        <div>
          <span className="text-zinc-500 block text-[10px] uppercase">RDTSC Assembly Cycles</span>
          <div className="flex items-center space-x-1 text-white font-bold text-sm">
            <Cpu className="w-3.5 h-3.5 text-zinc-300" />
            <span>{currentPacket.cycles_asm}</span>
            <span className="text-xs text-zinc-400 font-normal">cycles</span>
          </div>
          <span className="text-[10px] text-emerald-400">CPUID + RDTSC serialized</span>
        </div>
      </div>

      {/* 2. Visual 32-bit Register / Bitfield Breakdown */}
      <div className="space-y-2">
        <div className="flex items-center justify-between text-xs font-mono text-zinc-400">
          <span>IPv4 & TCP Register Bitfield Representation:</span>
          <span className="text-[11px] text-zinc-500">NASM Bitwise Operations: SHR / AND / TEST</span>
        </div>

        {/* IPv4 Header Register View */}
        <div className="grid grid-cols-4 gap-1 text-center font-mono text-xs">
          <div className="bg-zinc-900/90 border border-zinc-800 p-2 rounded">
            <span className="text-[10px] text-zinc-500 block">VER (4 bits)</span>
            <span className="text-white font-bold">{currentPacket.version}</span>
            <span className="text-[9px] text-zinc-500 block font-sans">SHR AL, 4</span>
          </div>
          <div className="bg-zinc-900/90 border border-zinc-800 p-2 rounded">
            <span className="text-[10px] text-zinc-500 block">IHL (4 bits)</span>
            <span className="text-white font-bold">{currentPacket.ihl} (20B)</span>
            <span className="text-[9px] text-zinc-500 block font-sans">AND AL, 0x0F</span>
          </div>
          <div className="bg-zinc-900/90 border border-zinc-800 p-2 rounded">
            <span className="text-[10px] text-zinc-500 block">TTL (8 bits)</span>
            <span className="text-white font-bold">{currentPacket.ttl}</span>
            <span className="text-[9px] text-zinc-500 block font-sans">Byte 22</span>
          </div>
          <div className="bg-zinc-900/90 border border-zinc-800 p-2 rounded">
            <span className="text-[10px] text-zinc-500 block">SEQ NUM (32 bits)</span>
            <span className="text-white font-bold truncate block">{currentPacket.seq}</span>
            <span className="text-[9px] text-zinc-500 block font-sans">BSWAP EAX</span>
          </div>
        </div>

        {/* TCP Flags Register View (CL register) */}
        <div className="bg-zinc-950/80 p-3 rounded-lg border border-white/5 space-y-2">
          <div className="flex justify-between items-center text-xs font-mono">
            <span className="text-zinc-400">
              TCP Flags Byte in Register <code className="text-zinc-200">CL</code>:
              <strong className="text-white ml-1">0x{currentPacket.flags.toString(16).padStart(2, '0').toUpperCase()}</strong>
              {' '}(Binary: <code className="text-zinc-300">{currentPacket.flags.toString(2).padStart(8, '0')}</code>)
            </span>
            <span className="text-[11px] text-zinc-400">
              Active: <strong className="text-white">{currentPacket.flags_str.trim() || 'NONE'}</strong>
            </span>
          </div>

          <div className="grid grid-cols-6 gap-1.5 font-mono text-center">
            {flagBits.map((fb) => (
              <div
                key={fb.name}
                className={`p-2 rounded border transition-all ${
                  fb.val === 1
                    ? 'bg-zinc-100 text-zinc-950 border-white shadow-sm font-bold'
                    : 'bg-zinc-900/40 text-zinc-500 border-zinc-800/80 font-normal'
                }`}
              >
                <div className="text-[10px] uppercase tracking-wide">{fb.name}</div>
                <div className="text-base my-0.5">{fb.val}</div>
                <div className="text-[9px] opacity-75">{fb.mask}</div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* 3. Raw Packet Hex Dump */}
      <div className="space-y-1.5">
        <div className="flex items-center justify-between text-xs font-mono text-zinc-400">
          <span className="flex items-center gap-1.5">
            <Terminal className="w-3.5 h-3.5 text-zinc-400" />
            Raw Frame Hex Octets (Ethernet + IP + Transport):
          </span>
          <span className="text-[11px] text-zinc-500">Direct Memory Buffer Pointer in RCX</span>
        </div>
        <div className="bg-zinc-950 p-3 rounded-lg border border-white/5 font-mono text-xs text-zinc-300 leading-relaxed overflow-x-auto selection:bg-zinc-700">
          <code className="tracking-widest">
            {currentPacket.hex_dump || '00 00 00 00 00 00'}
          </code>
        </div>
      </div>
    </div>
  );
};
