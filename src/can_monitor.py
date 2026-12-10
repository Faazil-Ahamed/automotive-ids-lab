#!/usr/bin/env python3
"""
Module 2: Real-Time CAN Bus Traffic Monitor & Decoder
Tracks per-ID frame counts, frequencies (Hz), inter-arrival times, and decoded telemetry.
"""

import time
from collections import defaultdict
import can

ECU_NAMES = {
    0x100: "Engine (RPM/Temp)",
    0x200: "ABS (Wheel Speed)",
    0x300: "Transmission",
    0x400: "Body Control",
}


def decode_payload(arb_id: int, data: bytes) -> str:
    """Decode raw CAN bytes into human-readable vehicle telemetry."""
    if arb_id == 0x100 and len(data) >= 4:
        rpm = (data[0] << 8) | data[1]
        return f"RPM={rpm} | Temp={data[2]}C | Throttle={data[3]}%"
    if arb_id == 0x200 and len(data) >= 8:
        return f"FL={data[1]} FR={data[3]} RL={data[5]} RR={data[7]} km/h"
    if arb_id == 0x300 and len(data) >= 2:
        return f"Gear={data[0]} | OilTemp={data[1]}C"
    if arb_id == 0x400 and len(data) >= 3:
        return f"Locks={data[0]} | Lights={data[1]} | Batt={data[2]/10:.1f}V"
    return f"RAW={data.hex(' ').upper()}"


class CANMonitor:
    def __init__(self, channel: str = "vcan0", window_sec: float = 2.0):
        self.bus = can.Bus(interface="socketcan", channel=channel)
        self.window_sec = window_sec
        self.total_counts = defaultdict(int)
        self.window_counts = defaultdict(int)
        self.last_seen = {}
        self.last_delta_ms = {}
        self.latest_decoded = {}

    def run(self) -> None:
        print(f"[*] Monitoring {self.bus.channel_info} (Summary refreshes every {self.window_sec}s)...")
        window_start = time.time()

        try:
            while True:
                msg = self.bus.recv(timeout=0.5)
                now = time.time()

                if msg is not None:
                    cid = msg.arbitration_id
                    if cid in self.last_seen:
                        self.last_delta_ms[cid] = (now - self.last_seen[cid]) * 1000.0
                    self.last_seen[cid] = now
                    self.total_counts[cid] += 1
                    self.window_counts[cid] += 1
                    self.latest_decoded[cid] = decode_payload(cid, msg.data)

                if now - window_start >= self.window_sec:
                    elapsed = now - window_start
                    self._print_dashboard(elapsed)
                    self.window_counts.clear()
                    window_start = now

        except KeyboardInterrupt:
            print("\n[*] Monitor stopped.")
        finally:
            self.bus.shutdown()

    def _print_dashboard(self, elapsed: float) -> None:
        print("\033[2J\033[H", end="")  # Clear terminal screen
        total_rate = sum(self.window_counts.values()) / elapsed
        print(f"=== LIVE CAN BUS MONITOR (vcan0) | Bus Load: {total_rate:.1f} frames/sec ===")
        print(f"{'CAN ID':<8} {'ECU / Role':<20} {'Rate (Hz)':<11} {'Delta (ms)':<12} {'Total':<8} {'Decoded Telemetry'}")
        print("-" * 92)

        for cid in sorted(self.total_counts.keys()):
            name = ECU_NAMES.get(cid, "UNKNOWN_ECU")
            hz = self.window_counts[cid] / elapsed
            delta = f"{self.last_delta_ms[cid]:.1f}" if cid in self.last_delta_ms else "-"
            decoded = self.latest_decoded.get(cid, "")
            print(f"{hex(cid):<8} {name:<20} {hz:<11.1f} {delta:<12} {self.total_counts[cid]:<8} {decoded}")


if __name__ == "__main__":
    monitor = CANMonitor(channel="vcan0", window_sec=2.0)
    monitor.run()
