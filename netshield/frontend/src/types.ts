export interface MetricsData {
  type?: string;
  timestamp_ms: number;
  pps: number;
  bps: number;
  mbps: number;
  ewma_pps: number;
  z_score_pps: number;
  active_flows: number;
  total_packets: number;
  total_threats: number;
  asm_avg_cycles: number;
  c_avg_cycles: number;
  speedup_ratio: number;
}

export interface AlertEvent {
  type: 'alert';
  timestamp_ms: number;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  attack: string;
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  description: string;
  total_threats: number;
}

export interface FlagsBreakdown {
  U: number;
  A: number;
  P: number;
  R: number;
  S: number;
  F: number;
}

export interface PacketSample {
  type: 'packet_sample';
  timestamp_ms: number;
  len: number;
  eth_type: string;
  version: number;
  ihl: number;
  ttl: number;
  proto: string;
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  seq: number;
  payload_len: number;
  flags: number;
  flags_str: string;
  flags_breakdown: FlagsBreakdown;
  checksum: number;
  checksum_valid: boolean;
  cycles_asm: number;
  hex_dump: string;
}

export interface BlockedIpRecord {
  ip: string;
  rule_name: string;
  dry_run: boolean;
  applied: boolean;
  action: string;
  status: string;
}
