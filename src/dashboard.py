#!/usr/bin/env python3
"""
Module 4: Automotive SOC Security Monitoring Dashboard
Visualizes live vcan0 bus load, historical IDS alerts, per-ECU targeting, and severity trends.
"""

import json
import os
import time
from collections import Counter
import can
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

st.set_page_config(
    page_title="Automotive CAN IDS — SOC Dashboard",
    page_icon="🛡️",
    layout="wide",
)

ALERTS_CSV = "logs/ids_alerts.csv"
GT_CSV = "logs/ground_truth.csv"
CONFIG_JSON = "configs/ids_rules.json"


def load_config() -> dict:
    with open(CONFIG_JSON, "r", encoding="utf-8") as f:
        return json.load(f)


def sample_live_bus(channel: str = "vcan0", duration: float = 0.6) -> tuple[float, dict]:
    """Briefly sample vcan0 to measure current bus FPS and per-ID Hz."""
    counts = Counter()
    start = time.time()
    try:
        bus = can.Bus(interface="socketcan", channel=channel)
        while time.time() - start < duration:
            msg = bus.recv(timeout=0.05)
            if msg is not None:
                counts[hex(msg.arbitration_id)] += 1
        bus.shutdown()
    except Exception:
        return 0.0, {}

    elapsed = max(time.time() - start, 0.001)
    total_fps = sum(counts.values()) / elapsed
    per_id_hz = {cid: round(cnt / elapsed, 1) for cid, cnt in counts.items()}
    return round(total_fps, 1), per_id_hz


def load_alerts() -> pd.DataFrame:
    if not os.path.exists(ALERTS_CSV):
        return pd.DataFrame()
    df = pd.read_csv(ALERTS_CSV)
    if not df.empty:
        df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)
    return df


# --- SIDEBAR CONTROLS ---
cfg = load_config()
st.sidebar.title("SOC Controls")
auto_refresh = st.sidebar.checkbox("Live Auto-Refresh (3s)", value=False)
sample_bus = st.sidebar.checkbox("Sample Live vcan0 Bus", value=True)

if st.sidebar.button("Refresh Now"):
    st.rerun()

st.sidebar.markdown("---")
st.sidebar.subheader("Active IDS Thresholds")
st.sidebar.write(f"**Bus Flood Limit:** `{cfg['bus_flood_threshold_fps']} fps`")
st.sidebar.write(f"**Freq Multiplier:** `{cfg['frequency_multiplier_threshold']}x`")
st.sidebar.write(f"**Replay Ratio:** `< {cfg['replay_min_interval_ratio']}x cycle`")

# --- HEADER ---
st.title("Automotive Security Operations Center (CAN Bus IDS)")
st.caption("Real-Time SocketCAN (vcan0) Telemetry, Intrusion Detection Alerts & ECU Behavioral Analytics")

df = load_alerts()

# Live bus snapshot
live_fps, live_id_hz = (0.0, {})
if sample_bus:
    live_fps, live_id_hz = sample_live_bus(cfg["interface"], duration=0.5)

# --- TOP KPI METRICS ---
col1, col2, col3, col4 = st.columns(4)
total_alerts = len(df)
critical_alerts = len(df[df["severity"] == "CRITICAL"]) if not df.empty else 0
targeted_ecus = df["can_id"].nunique() if not df.empty else 0

col1.metric("Live Bus Load (vcan0)", f"{live_fps} fps", delta="Normal ~37 fps" if live_fps < 100 else "FLOOD DETECTED", delta_color="normal" if live_fps < 100 else "inverse")
col2.metric("Total IDS Alerts", total_alerts)
col3.metric("Critical Flood Alerts", critical_alerts)
col4.metric("Distinct IDs Flagged", targeted_ecus)

st.markdown("---")

# --- LIVE PER-ECU FREQUENCY CHART ---
st.subheader("Live Per-CAN ID Transmission Rate (Hz)")
if live_id_hz:
    live_df = pd.DataFrame(
        [{"CAN ID": cid, "Observed Hz": hz} for cid, hz in sorted(live_id_hz.items())]
    )
    fig_live = px.bar(
        live_df,
        x="CAN ID",
        y="Observed Hz",
        color="CAN ID",
        text="Observed Hz",
        title="Current Bus Activity Snapshot (vcan0)",
    )
    fig_live.update_traces(textposition="outside")
    fig_live.update_layout(height=320, showlegend=False)
    st.plotly_chart(fig_live, use_container_width=True)
else:
    st.info("No active frames detected on vcan0 during sample window. Start `src/ecu_simulator.py` to stream live telemetry.")

if df.empty:
    st.warning("No alerts logged yet in `logs/ids_alerts.csv`. Run `src/ids_engine.py` and `src/attack_simulator.py` to populate alerts.")
    st.stop()

# --- FILTER BAR ---
st.subheader("Incident Investigation & Alert Analytics")
fcol1, fcol2 = st.columns(2)
selected_sev = fcol1.multiselect(
    "Filter by Severity",
    options=sorted(df["severity"].unique()),
    default=sorted(df["severity"].unique()),
)
selected_rules = fcol2.multiselect(
    "Filter by Detection Rule",
    options=sorted(df["rule"].unique()),
    default=sorted(df["rule"].unique()),
)

filtered_df = df[df["severity"].isin(selected_sev) & df["rule"].isin(selected_rules)].copy()

# --- CHARTS ROW ---
c1, c2 = st.columns(2)

with c1:
    rule_counts = filtered_df.groupby(["rule", "severity"]).size().reset_index(name="count")
    fig_rules = px.bar(
        rule_counts,
        x="rule",
        y="count",
        color="severity",
        color_discrete_map={"CRITICAL": "#d62728", "HIGH": "#ff7f0e", "MEDIUM": "#ffbb00"},
        title="Alerts by Attack Category & Severity",
    )
    fig_rules.update_layout(height=360)
    st.plotly_chart(fig_rules, use_container_width=True)

with c2:
    ecu_counts = filtered_df.groupby(["can_id", "ecu_name"]).size().reset_index(name="alerts")
    ecu_counts["label"] = ecu_counts["can_id"] + " (" + ecu_counts["ecu_name"] + ")"
    fig_ecu = px.pie(
        ecu_counts,
        names="label",
        values="alerts",
        hole=0.45,
        title="Alert Distribution by Targeted CAN ID / ECU",
    )
    fig_ecu.update_layout(height=360)
    st.plotly_chart(fig_ecu, use_container_width=True)

# --- ALERT TIMELINE ---
timeline_df = (
    filtered_df.set_index("timestamp")
    .resample("2s")
    .size()
    .reset_index(name="alert_count")
)
fig_time = px.area(
    timeline_df,
    x="timestamp",
    y="alert_count",
    title="IDS Alert Frequency Timeline (2-Second Buckets)",
    markers=True,
)
fig_time.update_layout(height=300)
st.plotly_chart(fig_time, use_container_width=True)

# --- INVESTIGATION LOG TABLE ---
st.subheader("Detailed Alert Log (Newest First)")
display_cols = ["timestamp", "severity", "rule", "can_id", "ecu_name", "observed_value", "threshold", "payload", "description"]
st.dataframe(
    filtered_df.sort_values("timestamp", ascending=False)[display_cols],
    use_container_width=True,
    height=320,
)

# --- GROUND TRUTH COMPARISON (IF AVAILABLE) ---
if os.path.exists(GT_CSV):
    with st.expander("View Labelled Ground-Truth Attack Runs (Evaluation Reference)"):
        gt_df = pd.read_csv(GT_CSV)
        st.dataframe(gt_df, use_container_width=True)

if auto_refresh:
    time.sleep(3)
    st.rerun()
