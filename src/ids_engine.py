#!/usr/bin/env python3
"""
Module 3: Rule-Based Automotive Intrusion Detection System (IDS)
Detects Unknown CAN IDs, Bus Flooding, Replay-Like Traffic, and Frequency Anomalies.
Outputs structured JSONL and CSV logs for Streamlit and Wazuh integration.
"""

import csv
import json
import os
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
import can


class AutomotiveIDS:
    def __init__(self, config_path: str = "configs/ids_rules.json"):
        with open(config_path, "r", encoding="utf-8") as f:
            self.cfg = json.load(f)

        self.channel = self.cfg["interface"]
        self.window_sec = self.cfg["window_seconds"]
        self.cooldown_sec = self.cfg["alert_cooldown_seconds"]
        self.flood_fps = self.cfg["bus_flood_threshold_fps"]
        self.freq_mult = self.cfg["frequency_multiplier_threshold"]
        self.replay_ratio = self.cfg["replay_min_interval_ratio"]

        self.authorized = {
            int(cid, 16): meta for cid, meta in self.cfg["authorized_ecus"].items()
        }

        self.bus = can.Bus(interface="socketcan", channel=self.channel)

        # Sliding-window state
        self.all_timestamps = deque()
        self.id_timestamps = defaultdict(deque)
        self.last_frame_state = {}  # cid -> (timestamp, payload_hex)
        self.last_alert_time = {}   # (rule_name, cid) -> timestamp
        self.alert_counts = defaultdict(int)
        self.total_frames = 0

        # Prepare log files
        os.makedirs("logs", exist_ok=True)
        self.jsonl_path = "logs/ids_alerts.jsonl"
        self.csv_path = "logs/ids_alerts.csv"
        self._init_csv()

    def _init_csv(self) -> None:
        if not os.path.exists(self.csv_path):
            with open(self.csv_path, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow([
                    "timestamp", "severity", "rule", "can_id", "ecu_name",
                    "observed_value", "threshold", "payload", "description"
                ])

    def _emit_alert(
        self,
        severity: str,
        rule: str,
        cid: int,
        observed: str,
        threshold: str,
        payload_hex: str,
        description: str,
    ) -> None:
        now = time.time()
        key = (rule, cid)
        if now - self.last_alert_time.get(key, 0.0) < self.cooldown_sec:
            return
        self.last_alert_time[key] = now
        self.alert_counts[rule] += 1

        ecu_name = self.authorized[cid]["name"] if cid in self.authorized else "UNAUTHORIZED_NODE"
        iso_ts = datetime.now(timezone.utc).isoformat()

        alert_obj = {
            "timestamp": iso_ts,
            "integration": "automotive-can-ids",
            "severity": severity,
            "rule": rule,
            "can_id": hex(cid),
            "ecu_name": ecu_name,
            "observed_value": observed,
            "threshold": threshold,
            "payload": payload_hex,
            "description": description,
        }

        # Console alert
        print(
            f"[ALERT][{severity}] {iso_ts} | {rule} | ID={hex(cid)} ({ecu_name}) | "
            f"{description} [Obs: {observed} / Thr: {threshold}]"
        )

        # Append JSONL (for Wazuh)
        with open(self.jsonl_path, "a", encoding="utf-8") as jf:
            jf.write(json.dumps(alert_obj) + "\n")

        # Append CSV (for Dashboard)
        with open(self.csv_path, "a", newline="", encoding="utf-8") as cf:
            writer = csv.writer(cf)
            writer.writerow([
                iso_ts, severity, rule, hex(cid), ecu_name,
                observed, threshold, payload_hex, description
            ])

    def inspect_frame(self, msg: can.Message, now: float) -> None:
        self.total_frames += 1
        cid = msg.arbitration_id
        payload_hex = msg.data.hex().upper()

        # Maintain 1-second sliding windows
        self.all_timestamps.append(now)
        while self.all_timestamps and now - self.all_timestamps[0] > self.window_sec:
            self.all_timestamps.popleft()

        id_q = self.id_timestamps[cid]
        id_q.append(now)
        while id_q and now - id_q[0] > self.window_sec:
            id_q.popleft()

        # RULE 1: Global CAN Bus Flooding (DoS)
        current_bus_fps = len(self.all_timestamps) / self.window_sec
        if current_bus_fps > self.flood_fps:
            self._emit_alert(
                severity="CRITICAL",
                rule="CAN_BUS_FLOODING",
                cid=cid,
                observed=f"{current_bus_fps:.1f} fps",
                threshold=f"{self.flood_fps:.1f} fps",
                payload_hex=payload_hex,
                description="High-rate bus saturation indicative of DoS flooding",
            )

        # RULE 2: Unknown / Unauthorized CAN ID
        if cid not in self.authorized:
            self._emit_alert(
                severity="HIGH",
                rule="UNKNOWN_CAN_ID",
                cid=cid,
                observed=hex(cid),
                threshold="Authorized IDs [0x100-0x400]",
                payload_hex=payload_hex,
                description="Frame transmitted using unwhitelisted arbitration ID",
            )
            self.last_frame_state[cid] = (now, payload_hex)
            return

        # Rules 3 & 4 apply to known ECUs
        meta = self.authorized[cid]
        expected_hz = meta["expected_hz"]
        expected_ms = meta["expected_interval_ms"]

        # RULE 3: Replay-Like Traffic (identical payload arriving way too fast)
        if cid in self.last_frame_state:
            prev_ts, prev_payload = self.last_frame_state[cid]
            delta_ms = (now - prev_ts) * 1000.0
            min_allowed_ms = expected_ms * self.replay_ratio
            if payload_hex == prev_payload and delta_ms < min_allowed_ms:
                self._emit_alert(
                    severity="HIGH",
                    rule="REPLAY_LIKE_TRAFFIC",
                    cid=cid,
                    observed=f"{delta_ms:.1f} ms (identical payload)",
                    threshold=f">={min_allowed_ms:.1f} ms",
                    payload_hex=payload_hex,
                    description="Rapid duplicate payload injection detected",
                )

        # RULE 4: Per-ECU Frequency Anomaly (spoofing alongside legitimate ECU)
        current_id_hz = len(id_q) / self.window_sec
        max_allowed_hz = expected_hz * self.freq_mult
        if current_id_hz > max_allowed_hz:
            self._emit_alert(
                severity="MEDIUM",
                rule="FREQUENCY_ANOMALY",
                cid=cid,
                observed=f"{current_id_hz:.1f} Hz",
                threshold=f"{max_allowed_hz:.1f} Hz",
                payload_hex=payload_hex,
                description=f"Abnormal transmission rate for {meta['name']}",
            )

        self.last_frame_state[cid] = (now, payload_hex)

    def run(self) -> None:
        print(f"[*] Automotive IDS active on {self.channel}...")
        print(f"[*] Logging alerts to {self.jsonl_path} and {self.csv_path}")
        try:
            while True:
                msg = self.bus.recv(timeout=0.5)
                if msg is not None:
                    self.inspect_frame(msg, time.time())
        except KeyboardInterrupt:
            print("\n[*] Shutting down IDS. Summary:")
            print(f"    Total frames inspected: {self.total_frames}")
            for rule, count in self.alert_counts.items():
                print(f"    - {rule}: {count} alerts")
        finally:
            self.bus.shutdown()


if __name__ == "__main__":
    ids = AutomotiveIDS()
    ids.run()
