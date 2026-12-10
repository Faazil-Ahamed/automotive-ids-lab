

"""
Module 1: 4-ECU Automotive CAN Bus Traffic Simulator
Simulates normal baseline traffic on SocketCAN (vcan0).
"""

import random
import threading
import time
import can


class ECUSimulator:
    def __init__(self, channel: str = "vcan0"):
        self.bus = can.Bus(interface="socketcan", channel=channel)
        self.running = threading.Event()
        self.running.set()
        self.threads = []

    def _send_frame(self, arb_id: int, data: list[int]) -> None:
        msg = can.Message(
            arbitration_id=arb_id,
            data=data,
            is_extended_id=False,
        )
        try:
            self.bus.send(msg)
        except can.CanError as exc:
            print(f"[ERROR] Failed to send ID {hex(arb_id)}: {exc}")

    def engine_ecu(self) -> None:
        """0x100 - Engine RPM & Coolant Temp (100 ms / 10 Hz)."""
        rpm = 850
        while self.running.is_set():
            rpm = max(750, min(4500, rpm + random.randint(-40, 45)))
            rpm_high = (rpm >> 8) & 0xFF
            rpm_low = rpm & 0xFF
            coolant_temp = random.randint(85, 92)
            throttle = random.randint(10, 35)
            payload = [rpm_high, rpm_low, coolant_temp, throttle, 0x01, 0x00, 0x00, 0x00]
            self._send_frame(0x100, payload)
            time.sleep(0.10)

    def abs_ecu(self) -> None:
        """0x200 - 4-Wheel Speed Sensors (50 ms / 20 Hz)."""
        base_speed = 60
        while self.running.is_set():
            base_speed = max(0, min(120, base_speed + random.randint(-1, 1)))
            w_fl = base_speed
            w_fr = base_speed
            w_rl = max(0, base_speed - random.randint(0, 1))
            w_rr = max(0, base_speed - random.randint(0, 1))
            payload = [0x00, w_fl, 0x00, w_fr, 0x00, w_rl, 0x00, w_rr]
            self._send_frame(0x200, payload)
            time.sleep(0.05)

    def transmission_ecu(self) -> None:
        """0x300 - Gear Position & Fluid Temp (200 ms / 5 Hz)."""
        while self.running.is_set():
            gear = 4
            oil_temp = random.randint(78, 84)
            payload = [gear, oil_temp, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00]
            self._send_frame(0x300, payload)
            time.sleep(0.20)

    def body_control_ecu(self) -> None:
        """0x400 - Doors, Lights & Battery Voltage (500 ms / 2 Hz)."""
        while self.running.is_set():
            doors_locked = 0x01
            headlights_on = 0x01
            battery_v = 142  # 14.2 V scaled by 10
            payload = [doors_locked, headlights_on, battery_v, 0x00, 0x00, 0x00, 0x00, 0x00]
            self._send_frame(0x400, payload)
            time.sleep(0.50)

    def start(self) -> None:
        ecu_tasks = [
            ("Engine-0x100", self.engine_ecu),
            ("ABS-0x200", self.abs_ecu),
            ("Trans-0x300", self.transmission_ecu),
            ("BCM-0x400", self.body_control_ecu),
        ]
        for name, target in ecu_tasks:
            t = threading.Thread(target=target, name=name, daemon=True)
            t.start()
            self.threads.append(t)

        print("[+] 4-ECU Simulation running on vcan0 (Press Ctrl+C to stop)...")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            print("\n[*] Stopping ECU simulation...")
            self.running.clear()
            for t in self.threads:
                t.join(timeout=1.0)
            self.bus.shutdown()
            print("[+] Bus cleanly shut down.")


if __name__ == "__main__":
    sim = ECUSimulator(channel="vcan0")
    sim.start()


