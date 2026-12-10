# 🛡️ Automotive Security Monitoring & Intrusion Detection Lab (CAN Bus IDS + Wazuh SIEM)

![Python](https://img.shields.io/badge/Python-3.11%2B-blue?logo=python&logoColor=white)
![SocketCAN](https://img.shields.io/badge/Linux-SocketCAN%20(vcan0)-orange?logo=linux&logoColor=white)
![SIEM](https://img.shields.io/badge/Wazuh%20SIEM-4.14.10-00a9e0?logo=wazuh&logoColor=white)
![Dashboard](https://img.shields.io/badge/Dashboard-Streamlit%20%2B%20Plotly-ff4b4b?logo=streamlit&logoColor=white)
![Platform](https://img.shields.io/badge/Lab-Kali%20Linux%20%26%20Ubuntu-557C94)

![Automotive CAN Bus Intrusion Detection & Wazuh SIEM Architecture](screenshots/architecture_diagram.png)

An end-to-end **Automotive Security Operations Center (VSOC)** and **Controller Area Network (CAN) Intrusion Detection System** built on Linux **SocketCAN (`vcan0`)**. This project simulates multi-ECU in-vehicle network traffic, detects four distinct CAN bus attack vectors in real time using configurable behavioral baselines, visualizes live telemetry on a **Streamlit + Plotly** dashboard, and forwards structured JSON alerts to a **Wazuh 4.14.10 Manager** for centralized SIEM correlation and automated incident triage.

---

## 📌 Why Automotive CAN Security Matters

Modern vehicles rely on the **CAN 2.0** protocol to connect safety-critical Electronic Control Units (ECUs) over a shared broadcast bus. Because classic CAN frames lack **source addresses, encryption, or Message Authentication Codes (MACs)**, any compromised node or rogue OBD-II diagnostic device connected to the bus can:
- **Spoof** safety-critical commands (wheel speed, engine RPM, braking).
- **Replay** captured legitimate frames at accelerated rates.
- **Flood** the bus using dominant low-value arbitration IDs (e.g., `0x000`), starving legitimate ECUs via bitwise arbitration priority and causing Denial-of-Service (DoS).

This lab demonstrates how **specification- and behavior-based anomaly detection** identifies these attacks without modifying legacy CAN frame structures.

---

## 🏗️ System Architecture

```mermaid
flowchart LR
    subgraph Kali["Kali Linux Sensor Host (kali-automotive-ids)"]
        ECU["ecu_simulator.py<br/>4 Virtual ECUs (~37 fps)"]
        ATK["attack_simulator.py<br/>Labelled Attack Injector"]
        VCAN(("Linux Kernel<br/>SocketCAN (vcan0)"))
        MON["can_monitor.py<br/>Live Hz & Payload Decoder"]
        IDS["ids_engine.py<br/>Rule-Based Detection Engine"]
        CSV["logs/ids_alerts.csv"]
        JSONL["logs/ids_alerts.jsonl"]
        DASH["dashboard.py<br/>Streamlit + Plotly SOC UI"]
        TRIAGE["investigate_incident.py<br/>Automated Triage Report"]
        AGENT["Wazuh Agent 4.14.10"]

        ECU --> VCAN
        ATK --> VCAN
        VCAN --> MON
        VCAN --> IDS
        IDS --> CSV
        IDS --> JSONL
        CSV --> DASH
        VCAN -.->|Live Bus Sampling| DASH
        CSV --> TRIAGE
        JSONL --> AGENT
    end

    subgraph Ubuntu["Ubuntu Server (192.168.61.130)"]
        MGR["Wazuh 4.14.10 Manager<br/>Custom Rules 100200–100204"]
        SIEM["Wazuh Threat Hunting Dashboard"]
        MGR --> SIEM
    end

    AGENT -->|TCP/1514 Encrypted Event Stream| MGR
```

---

## 📂 Repository Structure

```text
automotive-ids-lab/
├── configs/
│   └── ids_rules.json              # Authorized ECU whitelist, expected Hz/ms baselines & thresholds
├── src/
│   ├── ecu_simulator.py            # Multi-threaded 4-ECU baseline CAN traffic generator
│   ├── can_monitor.py              # Real-time CLI traffic monitor & Big-Endian payload decoder
│   ├── ids_engine.py               # 4-rule sliding-window IDS engine (JSONL + CSV output)
│   ├── attack_simulator.py         # Menu-driven attack injector with ground-truth logging
│   ├── dashboard.py                # Interactive Streamlit + Plotly SOC monitoring dashboard
│   └── investigate_incident.py     # Automated incident triage & containment report generator
├── logs/
│   ├── ids_alerts.csv              # Structured alert dataset consumed by Streamlit & triage
│   ├── ids_alerts.jsonl            # Newline-delimited JSON alerts tailed by Wazuh Agent
│   ├── ground_truth.csv            # Timestamped ground-truth attack windows for validation
│   └── incident_report.md          # Auto-generated SOC investigation report
├── captures/
│   └── baseline_and_anomaly.pcapng # Wireshark SocketCAN packet capture
├── screenshots/
│   ├── architecture_diagram.png    # End-to-end system & data flow architecture diagram
│   └── 1.png – 15.jpg              # Step-by-step verification captures across all 5 modules
└── setup_vcan.sh                   # Helper script to initialize kernel modules & vcan0
```

---

## 🔬 Five-Module Implementation & Visual Walkthrough

### Module 1: SocketCAN Virtual Network & 4-ECU Baseline Simulation

The virtual CAN bus (`vcan0`) is initialized using Linux `can`, `can_raw`, and `vcan` kernel modules. `src/ecu_simulator.py` spawns four concurrent daemon threads modeling deterministic in-vehicle ECUs with realistic Big-Endian telemetry packing:

| Arbitration ID | ECU Role | Cycle Time | Expected Rate | Simulated Payload Telemetry |
| :--- | :--- | :---: | :---: | :--- |
| **`0x100`** | Engine Control Module | `100 ms` | `10.0 Hz` | Engine RPM (16-bit Big-Endian), Coolant Temp (°C), Throttle (%) |
| **`0x200`** | ABS / Wheel Speed | `50 ms` | `20.0 Hz` | 4-Wheel Speeds (`FL`, `FR`, `RL`, `RR` in km/h) |
| **`0x300`** | Transmission Control | `200 ms` | `5.0 Hz` | Active Gear, Transmission Oil Temp (°C), Clutch State |
| **`0x400`** | Body Control Module | `500 ms` | `2.0 Hz` | Door Lock State, Headlights, Battery Voltage (`14.2 V`) |

* **Aggregate Baseline Load:** `~37.0 frames/sec` (`10 + 20 + 5 + 2 Hz`).

| SocketCAN `vcan0` Kernel Interface & `python-can` Setup | Single-Frame `cansend` / `candump` Verification |
| :---: | :---: |
| ![SocketCAN Setup](screenshots/1.png) | ![cansend candump](screenshots/2.png) |

| 4-ECU Baseline Simulation & Timestamped `candump -ta` | Rogue Frame Injection (`0x666`) Isolation |
| :---: | :---: |
| ![4-ECU Simulator](screenshots/3.jpg) | ![Rogue Frame Isolation](screenshots/4.png) |

---

### Module 2: Real-Time CAN Traffic Monitor & Telemetry Decoder

`src/can_monitor.py` continuously reads `vcan0` frames, calculates rolling transmission rates (Hz) and inter-arrival times ($\Delta t$ in milliseconds), unpacks raw hex bytes into engineering values, and highlights unwhitelisted arbitration IDs in real time.

| Normal Baseline Telemetry (`37.0 frames/sec`) | Live Anomaly Detection (`0x666` Injection at `5.5 ms` Delta) |
| :---: | :---: |
| ![Normal CAN Monitor](screenshots/5.png) | ![Anomaly CAN Monitor](screenshots/6.png) |

---

### Module 3: Rule-Based Intrusion Detection Engine & Validation

`src/ids_engine.py` evaluates every incoming frame against `configs/ids_rules.json` using 1-second sliding windows and per-rule alert cooldowns to prevent log storms:

| Rule Identifier | Severity | Detection Mechanism | Configured Threshold |
| :--- | :---: | :--- | :--- |
| **`CAN_BUS_FLOODING`** | `CRITICAL` | Global bus saturation over a 1-second sliding window | `> 100.0 fps` (`> 2.5x` baseline) |
| **`UNKNOWN_CAN_ID`** | `HIGH` | Frame arbitration ID absent from authorized ECU whitelist | Not in `[0x100–0x400]` |
| **`REPLAY_LIKE_TRAFFIC`** | `HIGH` | Identical payload repeated faster than half the ECU's cycle time | `Delta < 0.5x` expected cycle |
| **`FREQUENCY_ANOMALY`** | `MEDIUM` | Per-ID transmission rate exceeds expected ECU frequency | `> 1.8x` expected ECU Hz |

#### Controlled Evaluation Results (`src/attack_simulator.py`)
- **False-Positive Rate (Baseline):** **0 alerts** during extended normal 4-ECU operation (confirming threshold resilience against Python thread scheduling jitter).
- **True-Positive Detection Coverage:** **4 / 4 attack categories detected** across labelled evaluation runs (`30` unauthorized `0x666` frames, `192` replayed `0x100` frames, `146` spoofed `0x200` frames, and `640` dominant `0x000` flood frames).

| Live IDS Engine Detections Across All 4 Attack Categories | Ground-Truth (`ground_truth.csv`) vs. IDS Alerts (`ids_alerts.csv`) |
| :---: | :---: |
| ![IDS Engine Detections](screenshots/7.jpg) | ![CSV Ground Truth Comparison](screenshots/8.jpg) |

---

### Module 4: Streamlit + Plotly Security Monitoring Dashboard

`src/dashboard.py` provides an interactive VSOC interface (`http://localhost:8501`) capable of sampling live `vcan0` traffic while analyzing historical alert logs:
- **Normal State:** Displays `37.9 fps` live bus load with green baseline status and proportional per-ECU Hz bars (`0x200` ABS at `18.9 Hz`, `0x100` Engine at `11.4 Hz`, `0x300` Transmission at `5.7 Hz`, `0x400` BCM at `1.9 Hz`).
- **Active DoS Flood State:** Captures real-time bus saturation spikes up to **`279.0 fps` (`↑ FLOOD DETECTED`)**, dynamically updating severity filters, per-ECU impact distribution (`33.3%` Engine, `20.8%` ABS, `16.7%` `0x0`, `12.5%` Transmission), and 2-second alert frequency timelines.

| Dashboard Overview — Normal Baseline State (`37.9 fps`) | Incident Investigation Charts & ECU Impact Breakdown |
| :---: | :---: |
| ![Dashboard Normal State](screenshots/9.png) | ![Dashboard Analytics](screenshots/10.png) |

| Detailed Alert Log Table & Ground-Truth Reference | Real-Time Flood Spike Detection (`279.0 fps` During Attack) |
| :---: | :---: |
| ![Dashboard Alert Table](screenshots/11.png) | ![Dashboard Live Flood Spike](screenshots/12.png) |

---

### Module 5: Incident Investigation & Wazuh 4.14.10 SIEM Integration

To replicate enterprise VSOC telemetry forwarding, a **Wazuh Agent (`kali-automotive-ids`)** monitors `logs/ids_alerts.jsonl` via `<log_format>json</log_format>` and ships events to the **Wazuh 4.14.10 Manager (`192.168.61.130`)**.

#### Custom Wazuh Detection Rules (`/var/ossec/etc/rules/local_rules.xml`)

| Wazuh Rule ID | Parent SID | Level | Trigger Condition (`data.rule`) | Description |
| :---: | :---: | :---: | :--- | :--- |
| **`100200`** | JSON Decoder | `3` | `integration: automotive-can-ids` | Base grouping rule for Automotive CAN IDS events |
| **`100201`** | `100200` | `10` | `UNKNOWN_CAN_ID` | Unauthorized CAN ID detected on bus |
| **`100202`** | `100200` | `10` | `REPLAY_LIKE_TRAFFIC` | Rapid duplicate payload replay injection detected |
| **`100203`** | `100200` | `7` | `FREQUENCY_ANOMALY` | Abnormal per-ECU transmission frequency spike |
| **`100204`** | `100200` | `12` | `CAN_BUS_FLOODING` | Critical CAN bus DoS saturation (`> 100 fps`) |

#### Automated Triage & Containment Summary (`src/investigate_incident.py`)
Across cumulative test campaigns (**`141` total alerts triaged**), the investigation engine correlated peak flood rates of **`270.0 fps`** and mapped findings to industry-standard automotive defenses (**ISO/SAE 21434** & **AUTOSAR SecOC**):
- **CAN Bus Flooding (`76` CRITICAL):** Enforce CAN controller bus-off recovery and ingress rate-limiting at the Central Gateway.
- **Unknown CAN ID (`24` HIGH):** Apply hardware acceptance filters and OBD-II diagnostic firewall ACLs.
- **Replay-Like Traffic (`21` HIGH):** Deploy **SecOC (Secure Onboard Communication)** freshness counters and truncated CMACs on safety-critical ECUs.
- **Frequency Anomaly (`20` MEDIUM):** Isolate compromised sub-bus branches and verify ECU firmware integrity.

| Wazuh Threat Hunting — Flood & Frequency Events (`100201–100204`) | Wazuh Threat Hunting — Replay & Unauthorized Payload Events |
| :---: | :---: |
| ![Wazuh Threat Hunting 1](screenshots/13.jpg) | ![Wazuh Threat Hunting 2](screenshots/14.png) |

| Automated Markdown SOC Incident Investigation Report (`logs/incident_report.md`) |
| :---: |
| ![Incident Investigation Report](screenshots/15.jpg) |

---

## 🚀 Quickstart & Reproduction Guide

### 1. Initialize SocketCAN (`vcan0`) & Python Environment
```bash
git clone [https://github.com/](https://github.com/)<your-username>/automotive-ids-lab.git
cd automotive-ids-lab

sudo apt update && sudo apt install -y can-utils python3-venv wireshark
chmod +x setup_vcan.sh && ./setup_vcan.sh

python3 -m venv venv
source venv/bin/activate
pip install python-can streamlit plotly pandas
```

### 2. Run the Baseline Simulator, Monitor & IDS Engine
Open separate terminals (with `source venv/bin/activate` active in each):
```bash
# Terminal 1: Start 4-ECU baseline traffic (~37 fps)
python3 src/ecu_simulator.py

# Terminal 2: Start the Rule-Based IDS Engine
python3 src/ids_engine.py

# Terminal 3: Launch the Streamlit + Plotly SOC Dashboard
streamlit run src/dashboard.py
```

### 3. Execute Labelled Attacks & Generate Incident Report
```bash
# Terminal 4: Run all 4 attack scenarios sequentially (Option 5)
python3 src/attack_simulator.py

# Generate automated Markdown SOC triage report
python3 src/investigate_incident.py
```

---

## 🛠️ Tech Stack & Standards Referenced
- **Protocols & Kernel Networking:** Linux SocketCAN (`PF_CAN`, `vcan0`), Classic CAN 2.0A (11-bit standard identifiers), `can-utils` (`candump`, `cansend`, `cangen`), Wireshark.
- **Detection & Analytics:** Python 3, `python-can`, `pandas`, `streamlit`, `plotly`.
- **SIEM & Telemetry:** Wazuh 4.14.10 Agent & Manager, JSON log collector, custom XML correlation rules (`100200`–`100204`).
- **Automotive Security Frameworks:** ISO/SAE 21434 (Road Vehicles — Cybersecurity Engineering), UN R155, AUTOSAR SecOC.
