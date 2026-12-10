#!/usr/bin/env python3
"""
Module 5: Automated SOC Incident Investigation & Triage Report Generator
Correlates IDS alerts with ground-truth attack windows and outputs a Markdown report.
"""

import os
from datetime import datetime, timezone
import pandas as pd

ALERTS_CSV = "logs/ids_alerts.csv"
GT_CSV = "logs/ground_truth.csv"
REPORT_MD = "logs/incident_report.md"

CONTAINMENT_PLAYBOOK = {
    "CAN_BUS_FLOODING": "Enable hardware CAN controller bus-off recovery & rate-limit ingress frames at Central Gateway.",
    "UNKNOWN_CAN_ID": "Block unwhitelisted arbitration IDs at OBD-II / Telematics gateway firewall; inspect physical diagnostic port.",
    "REPLAY_LIKE_TRAFFIC": "Enforce SecOC (Secure Onboard Communication) freshness counters / rolling MACs on safety-critical ECUs.",
    "FREQUENCY_ANOMALY": "Isolate suspect sub-bus branch and audit ECU firmware integrity for masquerading tasks.",
}


def generate_report() -> None:
    if not os.path.exists(ALERTS_CSV):
        print("[!] No alerts file found at logs/ids_alerts.csv")
        return

    df = pd.read_csv(ALERTS_CSV)
    if df.empty:
        print("[!] Alert log is empty.")
        return

    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)
    start_time = df["timestamp"].min()
    end_time = df["timestamp"].max()
    duration_sec = (end_time - start_time).total_seconds()

    lines = [
        "# Automotive CAN Bus Incident Investigation Report",
        f"- **Generated (UTC):** {datetime.now(timezone.utc).isoformat()}",
        f"- **Monitored Interface:** `vcan0` (Sensor Host: `kali-automotive-ids`)",
        f"- **SIEM Forwarder:** Wazuh 4.14.10 Manager (`192.168.61.130`)",
        f"- **Incident Window:** `{start_time}` to `{end_time}` ({duration_sec:.1f}s)",
        f"- **Total Alerts Triaged:** {len(df)}",
        "",
        "## 1. Severity & Attack Category Breakdown",
        "| Rule Category | Severity | Alert Count | Targeted CAN IDs |",
        "| :--- | :--- | :---: | :--- |",
    ]

    grouped = df.groupby(["rule", "severity"])
    for (rule, sev), grp in grouped:
        ids = ", ".join(sorted(grp["can_id"].unique()))
        lines.append(f"| `{rule}` | **{sev}** | {len(grp)} | `{ids}` |")

    lines.extend([
        "",
        "## 2. Targeted ECU Impact Analysis",
        "| CAN ID | ECU Role | Total Alerts | Peak Observed Metric | Sample Malicious Payload |",
        "| :--- | :--- | :---: | :--- | :--- |",
    ])

    for (cid, ecu), grp in df.groupby(["can_id", "ecu_name"]):
        sample_obs = grp["observed_value"].iloc[-1]
        sample_pay = grp["payload"].iloc[-1]
        lines.append(f"| `{cid}` | {ecu} | {len(grp)} | `{sample_obs}` | `{sample_pay}` |")

    lines.extend([
        "",
        "## 3. Recommended Containment & Remediation Actions",
    ])
    for rule in sorted(df["rule"].unique()):
        action = CONTAINMENT_PLAYBOOK.get(rule, "Review gateway ACLs and capture PCAP for deep forensics.")
        lines.append(f"- **{rule}:** {action}")

    if os.path.exists(GT_CSV):
        gt = pd.read_csv(GT_CSV)
        lines.extend([
            "",
            "## 4. Detection Validation Summary",
            f"- **Labelled Attack Scenarios Executed:** {len(gt)}",
            f"- **Rules Triggered:** {df['rule'].nunique()} / 4 expected categories",
        ])

    report_text = "\n".join(lines) + "\n"
    with open(REPORT_MD, "w", encoding="utf-8") as f:
        f.write(report_text)

    print(report_text)
    print(f"[+] Report saved to {REPORT_MD}")


if __name__ == "__main__":
    generate_report()
