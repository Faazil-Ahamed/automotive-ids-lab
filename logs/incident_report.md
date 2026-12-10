# Automotive CAN Bus Incident Investigation Report
- **Generated (UTC):** 2026-12-09T13:32:21.121531+00:00
- **Monitored Interface:** `vcan0` (Sensor Host: `kali-automotive-ids`)
- **SIEM Forwarder:** Wazuh 4.14.10 Manager (`192.168.61.130`)
- **Incident Window:** `2026-12-03 07:17:27.655282+00:00` to `2026-12-09 13:32:16.254068+00:00` (540888.6s)
- **Total Alerts Triaged:** 141

## 1. Severity & Attack Category Breakdown
| Rule Category | Severity | Alert Count | Targeted CAN IDs |
| :--- | :--- | :---: | :--- |
| `CAN_BUS_FLOODING` | **CRITICAL** | 76 | `0x0, 0x100, 0x200, 0x300, 0x400` |
| `FREQUENCY_ANOMALY` | **MEDIUM** | 20 | `0x100, 0x200` |
| `REPLAY_LIKE_TRAFFIC` | **HIGH** | 21 | `0x100, 0x200, 0x400` |
| `UNKNOWN_CAN_ID` | **HIGH** | 24 | `0x0, 0x666` |

## 2. Targeted ECU Impact Analysis
| CAN ID | ECU Role | Total Alerts | Peak Observed Metric | Sample Malicious Payload |
| :--- | :--- | :---: | :--- | :--- |
| `0x0` | UNAUTHORIZED_NODE | 20 | `270.0 fps` | `0000000000000000` |
| `0x100` | Engine_ECU | 39 | `269.0 fps` | `114D5A0A01000000` |
| `0x200` | ABS_ECU | 37 | `268.0 fps` | `0022002200210021` |
| `0x300` | Transmission_ECU | 16 | `270.0 fps` | `0453010000000000` |
| `0x400` | Body_Control_ECU | 15 | `269.0 fps` | `01018E0000000000` |
| `0x666` | UNAUTHORIZED_NODE | 14 | `0x666` | `DEADBEEF01020304` |

## 3. Recommended Containment & Remediation Actions
- **CAN_BUS_FLOODING:** Enable hardware CAN controller bus-off recovery & rate-limit ingress frames at Central Gateway.
- **FREQUENCY_ANOMALY:** Isolate suspect sub-bus branch and audit ECU firmware integrity for masquerading tasks.
- **REPLAY_LIKE_TRAFFIC:** Enforce SecOC (Secure Onboard Communication) freshness counters / rolling MACs on safety-critical ECUs.
- **UNKNOWN_CAN_ID:** Block unwhitelisted arbitration IDs at OBD-II / Telematics gateway firewall; inspect physical diagnostic port.

## 4. Detection Validation Summary
- **Labelled Attack Scenarios Executed:** 4
- **Rules Triggered:** 4 / 4 expected categories
