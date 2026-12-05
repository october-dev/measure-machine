"""Tests for measure-machine privacy guarantees, parsers, sync, and lab readiness output."""
from __future__ import annotations

import hashlib
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "measure_machine.py"


def make_minimal_mp4(path: Path, duration_sec: int = 120, width: int = 1920, height: int = 1080) -> None:
    """Create a minimal valid ISO BMFF header with mvhd + tkhd boxes (no ffmpeg needed)."""
    timescale = 1000
    mvhd_body = struct.pack(">4BIIII", 0, 0, 0, 0, 0, 0, timescale, duration_sec * timescale) + b"\x00" * 80
    mvhd = struct.pack(">I4s", 8 + len(mvhd_body), b"mvhd") + mvhd_body

    # tkhd v0: 4B version/flags + 72B header + 4B width(16.16) + 4B height(16.16)
    tkhd_body = b"\x00" * 76 + struct.pack(">II", width << 16, height << 16)
    tkhd = struct.pack(">I4s", 8 + len(tkhd_body), b"tkhd") + tkhd_body
    trak = struct.pack(">I4s", 8 + len(tkhd), b"trak") + tkhd

    moov = struct.pack(">I4s", 8 + len(mvhd) + len(trak), b"moov") + mvhd + trak
    ftyp = struct.pack(">I4s4sI", 16, b"ftyp", b"isom", 0)
    path.write_bytes(ftyp + moov)


class MeasureMachineTests(unittest.TestCase):
    def test_full_audit_privacy_sync_episodes_and_sim_separation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real_dir = root / "real_fleet"
            ep_dir = real_dir / "car_episode_01"
            ep_dir.mkdir(parents=True)

            # 1. Real car decoded CAN + OBD + GPS + raw VIN (must be stripped/flagged, NEVER leaked!)
            raw_vin = "KM8J3CA46KU998877"
            csv_path = ep_dir / "signals.csv"
            rows = [
                "timestamp,vin,rpm,coolant,steering_angle,brake_pressure,throttle_pos,dtc,lat,lon,weather,diagnosis,work_order,outcome",
            ]
            t0 = 1764800000.0
            for i in range(50):
                rows.append(
                    f"{t0 + i * 0.1:.2f},{raw_vin},2150,91,12.5,0.0,34.2,P0420,12.9716,77.5946,dry,catalyst_degraded,WO-401-replaced-cat,verified_fixed"
                )
            csv_path.write_text("\n".join(rows) + "\n", encoding="utf-8")

            # 2. Signed manifest with real SHA-256 chunk hash
            sha = hashlib.sha256(csv_path.read_bytes()).hexdigest()
            (ep_dir / "manifest.json").write_text(
                json.dumps({
                    "manifest_version": 1,
                    "wmi": "KM8",
                    "model_year": 2019,
                    "signature": "ed25519:deadbeef",
                    "chunks": [{"file": "signals.csv", "sha256": sha}],
                }),
                encoding="utf-8",
            )

            # 3. Paired 1080p MP4 video in same folder -> should count as synced!
            make_minimal_mp4(ep_dir / "dashcam.mp4", duration_sec=300, width=1920, height=1080)

            # 4. Hash-chained audit.jsonl (all read-only T0)
            (ep_dir / "audit.jsonl").write_text(
                "\n".join([
                    json.dumps({"ts": t0, "tier": "T0", "action": "dtcs", "prev_hash": "0" * 64, "hash": "a" * 64}),
                    json.dumps({"ts": t0 + 2, "tier": "T0", "action": "watch", "prev_hash": "a" * 64, "hash": "b" * 64}),
                ]) + "\n",
                encoding="utf-8",
            )

            # 5. Crane J1939 candump log
            crane_dir = root / "crane_logs"
            crane_dir.mkdir()
            (crane_dir / "crane.candump").write_text(
                "\n".join(
                    f"({t0 + i * 0.05:.3f}) can0 18F00400#0011223344556677" for i in range(40)
                ) + "\n",
                encoding="utf-8",
            )

            # 6. Simulated car run (MUST stay separated from real assets!)
            sim_dir = root / "sim_p0420"
            sim_dir.mkdir()
            (sim_dir / "sim_p0420.csv").write_text(
                "timestamp,vin,rpm,dtc\n1764800100,1G1PE5SB7F7000999,720,P0420\n1764800101,1G1PE5SB7F7000999,725,P0420\n",
                encoding="utf-8",
            )

            out_dir = root / "out"

            def run(*cmd: str) -> str:
                r = subprocess.run([sys.executable, str(SCRIPT), *cmd], capture_output=True, text=True)
                if r.returncode != 0:
                    self.fail(f"Command {cmd} failed:\nSTDOUT: {r.stdout}\nSTDERR: {r.stderr}")
                return r.stdout

            run("scan", "--out", str(out_dir), "--label", "real-cars-pilot", "--machine-class", "passenger_car", "--path", str(real_dir))
            run("scan", "--out", str(out_dir), "--label", "crane-j1939", "--machine-class", "crane", "--path", str(crane_dir))
            run("scan", "--out", str(out_dir), "--label", "sim-dev", "--machine-class", "passenger_car", "--path", str(sim_dir))
            run("status", "--out", str(out_dir), "--category", "consent_compliance=self_reported", "--connector", "Cat VisionLink=exists_inaccessible")
            run("report", "--out", str(out_dir), "--org", "car-use", "--dream", "Real multi-OEM cars and J1939 cranes with signed provenance.")
            rev = run("review", "--out", str(out_dir))
            self.assertIn("PASS", rev)

            measure = json.loads((out_dir / "measure.json").read_text(encoding="utf-8"))
            report_md = (out_dir / "report.md").read_text(encoding="utf-8")
            csv_txt = (out_dir / "machine_dataset_summary.csv").read_text(encoding="utf-8")

            # Privacy guarantees: ZERO leaks of VIN, GPS coords, or file paths!
            for blob in (json.dumps(measure), report_md, csv_txt):
                self.assertNotIn(raw_vin, blob)
                self.assertNotIn("12.9716", blob)
                self.assertNotIn(str(root), blob)

            agg = measure["aggregate"]
            self.assertEqual(agg["real_vs_simulated"]["distinct_real_assets"], 1)
            self.assertEqual(agg["real_vs_simulated"]["distinct_simulated_assets"], 1)
            self.assertEqual(agg["fault_episodes"]["complete_6of6_episodes"], 1)
            self.assertEqual(agg["video"]["synced_video_files"], 1)
            self.assertEqual(agg["video"]["resolutions"].get("1920x1080"), 1)
            self.assertEqual(agg["provenance_and_safety"]["manifests_ed25519_signed"], 1)
            self.assertEqual(agg["provenance_and_safety"]["manifest_chunks_verified"], 1)
            self.assertEqual(agg["provenance_and_safety"]["audit_chains_intact"], 1)
            self.assertEqual(agg["provenance_and_safety"]["audit_unsafe_or_write_events"], 0)
            self.assertTrue(agg["privacy_hygiene"]["needs_vin_stripping"])
            self.assertTrue(agg["privacy_hygiene"]["needs_gps_coarsening"])
            self.assertIn("SAE J1939", agg["protocols"])
            self.assertIn("Decoded CAN / opendbc", agg["protocols"])
            self.assertEqual(len(measure["category_status"]), 12)


if __name__ == "__main__":
    unittest.main()
