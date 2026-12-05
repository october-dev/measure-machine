#!/usr/bin/env python3
"""measure-machine: privacy-preserving local audit for car, truck, crane, ECU, and site datasets.

Zero network calls. Read-only. Numbers and allowlisted metadata only:
no raw VINs, no raw GPS coordinates, no file paths, no person names, no raw payloads.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import secrets
import statistics
import struct
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

VERSION = "0.1.0"
SKILL_DIR = Path(__file__).resolve().parent.parent
SOURCES_SPEC = json.loads((SKILL_DIR / "docs" / "sources.json").read_text(encoding="utf-8"))

# Strict regexes for privacy detection & leak prevention
VIN_RE = re.compile(r"\b([A-HJ-NPR-Z0-9]{17})\b")
DTC_RE = re.compile(r"\b([PCBU][0-3][0-9A-Fa-f]{3})\b")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
ABS_PATH_RE = re.compile(r"(?:/Users/|/home/|/var/|/tmp/|/mnt/|/Volumes/|[A-Za-z]:\\)")

SIM_VIN_MARKERS = {
    "1G1PE5SB7F7000999",
    "1HGBH41JXMN109186",
    "SIM00000000000001",
}
SIM_TEXT_RE = re.compile(r"(?:\bsim:[a-z0-9_-]+|\(sim\)|simulated\s+car|virtual\s+crane|car-use\s+--sim)", re.I)

# Signal taxonomy keyword matchers (matched against column/signal names only)
CONTROL_SIGNAL_HINTS = {
    "steer", "steering", "brake", "throttle", "accel", "pedal", "wheel_speed",
    "blinker", "turn_signal", "gear", "clutch", "cruise", "torque_cmd",
    "joystick", "boom_angle", "lmi", "load_moment", "outrigger", "slew", "hoist", "hydraulic",
}
J1939_HINTS = {
    "pgn", "spn", "fmi", "dm1", "dm2", "j1939", "isobus", "engine_hours",
    "oil_pressure", "boom_angle", "load_moment", "outrigger", "hydraulic",
}
ECU_HINTS = {
    "afr", "lambda", "boost", "map_kpa", "knock", "ignition_advance", "ve_table",
    "injector_duty", "pw1", "ego_cor", "spark_adv", "iat", "tps", "afr_target",
}
OBD_HINTS = {
    "rpm", "coolant", "ect", "ltft", "stft", "o2_", "maf", "vehicle.speed",
    "combustionengine", "dtc", "mil", "readiness", "freeze_frame", "battery_v", "control_module_voltage",
}
GPS_PII_HINTS = {"lat", "latitude", "lon", "lng", "longitude", "gps_lat", "gps_lon"}
CONTEXT_HINTS = {"weather", "ambient", "speed", "load", "terrain", "duty_cycle", "city", "region", "grade"}
DIAGNOSIS_HINTS = {"diagnosis", "root_cause", "technician_note", "tech_notes", "cause", "finding"}
FIX_HINTS = {"work_order", "repair", "parts", "labor", "labour", "fix_applied", "resolution"}
OUTCOME_HINTS = {"outcome", "verified_fixed", "fix_held", "followup", "post_fix", "recheck"}

ALLOWED_STATUSES = {"inspected", "exists_inaccessible", "self_reported", "confirmed_not_used", "unknown"}
ALLOWED_CLASSES = {
    "auto", "passenger_car", "commercial_truck", "crane", "excavator",
    "generator", "farm_isobus", "motorsport_ecu", "construction_site", "mixed",
}
SAFE_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._ -]{0,79}$")

# ISO 3779 VIN year code (10th char) -> approximate model year (2010..2030 cycle)
VIN_YEAR_MAP = {
    "A": 2010, "B": 2011, "C": 2012, "D": 2013, "E": 2014, "F": 2015,
    "G": 2016, "H": 2017, "J": 2018, "K": 2019, "L": 2020, "M": 2021,
    "N": 2022, "P": 2023, "R": 2024, "S": 2025, "T": 2026, "V": 2027,
    "W": 2028, "X": 2029, "Y": 2030, "1": 2001, "2": 2002, "3": 2003,
    "4": 2004, "5": 2005, "6": 2006, "7": 2007, "8": 2008, "9": 2009,
}

# Common WMI 3-char prefixes -> OEM group (privacy-safe manufacturer bucket)
WMI_OEM = {
    "JT": "Toyota/Lexus", "4T": "Toyota/Lexus", "5T": "Toyota/Lexus", "2T": "Toyota/Lexus",
    "JH": "Honda/Acura", "1H": "Honda/Acura", "2H": "Honda/Acura", "5J": "Honda/Acura",
    "KM": "Hyundai/Kia", "KN": "Hyundai/Kia", "5N": "Hyundai/Kia", "MA": "Mahindra/India-OEM",
    "MB": "Maruti/Tata/India-OEM", "MC": "India-OEM", "ME": "India-OEM",
    "WV": "VW Group", "WA": "Audi/VW Group", "1V": "VW Group", "3V": "VW Group",
    "1G": "GM", "2G": "GM", "3G": "GM", "1F": "Ford", "3F": "Ford", "5Y": "Tesla", "7S": "Tesla",
    "JN": "Nissan", "1N": "Nissan", "JM": "Mazda", "JF": "Subaru", "4S": "Subaru",
    "LS": "SAIC/MG", "LG": "BYD", "WB": "BMW", "WD": "Mercedes-Benz", "YV": "Volvo",
    "1F": "Ford", "1X": "Peterbilt", "1M": "Mack", "3A": "Freightliner", "1F": "Freightliner/Ford",
    "CAT": "Caterpillar", "1C": "Stellantis",
}


def wmi_to_oem(wmi: str) -> str:
    wmi = wmi.upper()
    if wmi in WMI_OEM:
        return WMI_OEM[wmi]
    if wmi[:2] in WMI_OEM:
        return WMI_OEM[wmi[:2]]
    return f"WMI:{wmi}"


def is_plausible_vin(token: str) -> bool:
    if len(token) != 17:
        return False
    # Must contain both letters and digits, and not look like a hex hash
    if not any(c.isalpha() for c in token) or not any(c.isdigit() for c in token):
        return False
    if all(c in "0123456789ABCDEF" for c in token):
        # Pure hex 17-char strings are unlikely VINs unless 10th char is valid year and last 5 are digits
        if not token[-5:].isdigit():
            return False
    return token[9] in VIN_YEAR_MAP


def validate_label(label: str) -> str:
    label = label.strip()
    if not SAFE_LABEL_RE.match(label) or ABS_PATH_RE.search(label) or EMAIL_RE.search(label) or "://" in label:
        raise ValueError(f"Unsafe label {label!r}: use letters, digits, hyphens, underscores, or spaces only.")
    return label


def load_or_create_salt(out_dir: Path, provided: str | None) -> tuple[str, str]:
    state_dir = out_dir / ".state"
    state_dir.mkdir(parents=True, exist_ok=True)
    salt_file = state_dir / "salt.txt"
    if provided:
        salt_file.write_text(provided.strip(), encoding="utf-8")
        return provided.strip(), "shared"
    if salt_file.exists():
        return salt_file.read_text(encoding="utf-8").strip(), "run_local"
    salt = secrets.token_hex(16)
    salt_file.write_text(salt, encoding="utf-8")
    return salt, "run_local"


def hash_id(salt: str, raw: str) -> str:
    return hashlib.sha256(f"{salt}:{raw.strip().upper()}".encode("utf-8")).hexdigest()[:16]


def parse_timestamp(val: Any) -> float | None:
    if val is None or val == "":
        return None
    if isinstance(val, (int, float)):
        v = float(val)
        if v > 1e12:
            v /= 1000.0
        if 946684800 <= v <= 2524608000:  # 2000..2050
            return v
        return None
    s = str(val).strip()
    if not s:
        return None
    try:
        v = float(s)
        if v > 1e12:
            v /= 1000.0
        if 946684800 <= v <= 2524608000:
            return v
    except ValueError:
        pass
    try:
        iso = s.replace("Z", "+00:00")
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        ts = dt.timestamp()
        if 946684800 <= ts <= 2524608000:
            return ts
    except ValueError:
        return None
    return None


def fmt_date(ts: float | None) -> str | None:
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d")


def parse_mp4_metadata(path: Path) -> dict[str, Any]:
    """Pure-Python ISO BMFF (MP4/MOV/M4V) header parser for duration & resolution."""
    info: dict[str, Any] = {"duration_sec": None, "width": None, "height": None}
    try:
        size = path.stat().st_size
        with path.open("rb") as f:
            def walk(start: int, end: int, depth: int = 0) -> None:
                if depth > 6:
                    return
                pos = start
                while pos + 8 <= end:
                    f.seek(pos)
                    hdr = f.read(8)
                    if len(hdr) < 8:
                        break
                    box_size, box_type = struct.unpack(">I4s", hdr)
                    hdr_len = 8
                    if box_size == 1:
                        ext = f.read(8)
                        if len(ext) < 8:
                            break
                        box_size = struct.unpack(">Q", ext)[0]
                        hdr_len = 16
                    elif box_size == 0:
                        box_size = end - pos
                    if box_size < hdr_len or pos + box_size > end:
                        break
                    body_start = pos + hdr_len
                    body_end = pos + box_size
                    if box_type in (b"moov", b"trak"):
                        walk(body_start, body_end, depth + 1)
                    elif box_type == b"mvhd" and info["duration_sec"] is None:
                        f.seek(body_start)
                        v_flags = f.read(4)
                        if len(v_flags) == 4:
                            ver = v_flags[0]
                            if ver == 1:
                                payload = f.read(28)
                                if len(payload) == 28:
                                    _, _, timescale, duration = struct.unpack(">QQIQ", payload)
                                    if timescale > 0:
                                        info["duration_sec"] = round(duration / timescale, 2)
                            else:
                                payload = f.read(16)
                                if len(payload) == 16:
                                    _, _, timescale, duration = struct.unpack(">IIII", payload)
                                    if timescale > 0:
                                        info["duration_sec"] = round(duration / timescale, 2)
                    elif box_type == b"tkhd":
                        f.seek(body_start)
                        v_flags = f.read(4)
                        if len(v_flags) == 4:
                            ver = v_flags[0]
                            off = 88 if ver == 1 else 76
                            if body_start + off + 8 <= body_end:
                                f.seek(body_start + off)
                                wh = f.read(8)
                                if len(wh) == 8:
                                    w_fp, h_fp = struct.unpack(">II", wh)
                                    w, h = w_fp >> 16, h_fp >> 16
                                    if w > 0 and h > 0 and (info["width"] is None or w * h > info["width"] * info["height"]):
                                        info["width"], info["height"] = w, h
                    pos += box_size

            walk(0, size)
    except OSError:
        pass
    return info


def inspect_car_use_manifest(path: Path) -> dict[str, Any]:
    """Verify car-use signed manifest structure & SHA-256 chunk hashes locally."""
    out = {
        "valid_schema": False,
        "has_ed25519_sig": False,
        "chunks_checked": 0,
        "chunks_verified": 0,
        "is_simulated": False,
        "wmi": None,
        "model_year": None,
        "asset_key": None,
    }
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return out
    if not isinstance(data, dict):
        return out
    raw_txt = json.dumps(data)
    if SIM_TEXT_RE.search(raw_txt) or data.get("simulated") is True or data.get("sim") is True:
        out["is_simulated"] = True
    if any(k in data for k in ("signature", "ed25519_signature", "sig")):
        out["has_ed25519_sig"] = True
    if any(k in data for k in ("chunks", "files", "schema", "manifest_version", "recorded_at", "started_at")):
        out["valid_schema"] = True
    if isinstance(data.get("wmi"), str) and len(data["wmi"].strip()) == 3:
        out["wmi"] = data["wmi"].strip().upper()
    if isinstance(data.get("model_year"), int):
        out["model_year"] = data["model_year"]
    for k in ("asset_id", "vehicle_id", "vin"):
        val = data.get(k)
        if isinstance(val, str) and val.strip():
            out["asset_key"] = val.strip()
            break
    # Verify any referenced chunk hashes in same folder
    chunks = data.get("chunks") or data.get("files") or []
    if isinstance(chunks, list):
        parent = path.parent
        for item in chunks:
            if not isinstance(item, dict):
                continue
            rel = item.get("file") or item.get("path") or item.get("name")
            expected = item.get("sha256")
            if isinstance(rel, str) and isinstance(expected, str):
                target = (parent / rel).resolve()
                try:
                    target.relative_to(parent.resolve())
                except ValueError:
                    continue
                if target.is_file():
                    out["chunks_checked"] += 1
                    h = hashlib.sha256()
                    with target.open("rb") as fh:
                        for blk in iter(lambda: fh.read(65536), b""):
                            h.update(blk)
                    if h.hexdigest().lower() == expected.lower():
                        out["chunks_verified"] += 1
    return out


def inspect_audit_jsonl(path: Path, max_rows: int | None = None) -> dict[str, Any]:
    """Verify hash-chained car-use audit.jsonl and count read vs write/unsafe events."""
    res = {
        "entries": 0,
        "chain_present": False,
        "chain_intact": True,
        "unsafe_or_write_events": 0,
        "is_simulated": False,
        "min_ts": None,
        "max_ts": None,
    }
    prev_hash: str | None = None
    try:
        with path.open("r", encoding="utf-8", errors="replace") as f:
            for idx, line in enumerate(f):
                if max_rows is not None and idx >= max_rows:
                    break
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except Exception:
                    continue
                if not isinstance(obj, dict):
                    continue
                res["entries"] += 1
                if SIM_TEXT_RE.search(line):
                    res["is_simulated"] = True
                ts = parse_timestamp(obj.get("ts") or obj.get("timestamp") or obj.get("time"))
                if ts is not None:
                    res["min_ts"] = ts if res["min_ts"] is None else min(res["min_ts"], ts)
                    res["max_ts"] = ts if res["max_ts"] is None else max(res["max_ts"], ts)
                tier = str(obj.get("tier", "")).upper()
                action = str(obj.get("action") or obj.get("tool") or obj.get("op") or "").lower()
                if tier in {"T1", "T2", "T3", "T4"} or any(w in action for w in ("clear_dtc", "write", "actuate", "flash", "control")):
                    res["unsafe_or_write_events"] += 1
                if "prev_hash" in obj or "hash" in obj:
                    res["chain_present"] = True
                    if prev_hash is not None and "prev_hash" in obj and obj["prev_hash"] != prev_hash:
                        res["chain_intact"] = False
                    if isinstance(obj.get("hash"), str):
                        prev_hash = obj["hash"]
    except OSError:
        pass
    return res


def classify_columns(cols: list[str]) -> set[str]:
    low = [c.strip().lower() for c in cols if c]
    joined = " ".join(low)
    tags: set[str] = set()
    if any(h in joined for h in CONTROL_SIGNAL_HINTS):
        tags.add("decoded_controls")
    if any(h in joined for h in J1939_HINTS):
        tags.add("j1939_heavy")
    if any(h in joined for h in ECU_HINTS):
        tags.add("aftermarket_ecu")
    if any(h in joined for h in OBD_HINTS):
        tags.add("obd_diagnostics")
    if any(h in low or f"_{h}" in joined for h in GPS_PII_HINTS):
        tags.add("gps_pii")
    if any(h in joined for h in CONTEXT_HINTS):
        tags.add("ep_context")
    if any(h in joined for h in DIAGNOSIS_HINTS):
        tags.add("ep_diagnosis")
    if any(h in joined for h in FIX_HINTS):
        tags.add("ep_fix")
    if any(h in joined for h in OUTCOME_HINTS):
        tags.add("ep_outcome")
    if any(k in low for k in ("can_id", "arb_id", "arbitration_id", "frame_id", "id_hex")):
        tags.add("raw_can_bus")
    return tags


def scan_source(
    root: Path,
    label: str,
    machine_class: str,
    mode: str,
    sample_files: int,
    sample_rows: int,
    salt: str,
) -> dict[str, Any]:
    """Scan one local directory or file and emit strictly allowlisted metrics."""
    if not root.exists():
        raise FileNotFoundError(f"Path not found: {root}")

    all_files: list[Path] = []
    if root.is_file():
        all_files = [root]
    else:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if not d.startswith(".") and d not in {"node_modules", "__pycache__", ".venv"})
            for fn in sorted(filenames):
                if not fn.startswith("."):
                    all_files.append(Path(dirpath) / fn)

    total_files_on_disk = len(all_files)
    total_bytes_on_disk = sum(p.stat().st_size for p in all_files if p.is_file())

    sampled = mode == "simple" and total_files_on_disk > sample_files
    scan_list = all_files[:sample_files] if sampled else all_files
    row_cap = sample_rows if mode == "simple" else None

    # Accumulators
    protocols: set[str] = set()
    categories_hit: set[str] = set()
    signal_names: set[str] = set()
    control_signals: set[str] = set()
    can_ids: set[str] = set()
    j1939_pgns: set[str] = set()
    dtcs: set[str] = set()

    real_assets: set[str] = set()
    sim_assets: set[str] = set()
    wmi_counts: Counter[str] = Counter()
    oem_counts: Counter[str] = Counter()
    year_counts: Counter[int] = Counter()

    telemetry_rows = 0
    can_frames = 0
    dbc_messages = 0
    dbc_signals = 0
    ecu_files = 0
    video_files = 0
    video_bytes = 0
    video_duration_sec = 0.0
    video_resolutions: Counter[str] = Counter()

    # Folder-level multimodal sync & episode tracking (folder key is hashed, never emitted)
    folder_telemetry_span: dict[str, tuple[float, float]] = {}
    folder_has_telemetry: set[str] = set()
    folder_video_sec: dict[str, float] = defaultdict(float)
    folder_video_files: dict[str, int] = defaultdict(int)
    folder_episode_parts: dict[str, set[str]] = defaultdict(set)
    folder_is_sim: set[str] = set()

    # Provenance & safety
    manifests_found = 0
    manifests_signed = 0
    chunks_checked = 0
    chunks_verified = 0
    audit_files = 0
    audit_entries = 0
    audit_chains_intact = 0
    audit_unsafe_events = 0
    bench_runs = 0
    bench_tasks = 0

    # Privacy flags
    raw_vin_files = 0
    raw_gps_files = 0
    consent_files = 0
    sim_files = 0
    real_files = 0

    all_ts_min: float | None = None
    all_ts_max: float | None = None
    sample_rates_hz: list[float] = []
    total_telemetry_duration_sec = 0.0

    def record_ts(ts: float | None, fkey: str) -> None:
        nonlocal all_ts_min, all_ts_max
        if ts is None:
            return
        all_ts_min = ts if all_ts_min is None else min(all_ts_min, ts)
        all_ts_max = ts if all_ts_max is None else max(all_ts_max, ts)
        if fkey not in folder_telemetry_span:
            folder_telemetry_span[fkey] = (ts, ts)
        else:
            lo, hi = folder_telemetry_span[fkey]
            folder_telemetry_span[fkey] = (min(lo, ts), max(hi, ts))

    def record_vin_like(token: str, is_sim_file: bool) -> None:
        nonlocal raw_vin_files
        token = token.upper()
        if token in SIM_VIN_MARKERS:
            sim_assets.add(hash_id(salt, token))
            return
        if is_sim_file:
            sim_assets.add(hash_id(salt, token))
        else:
            real_assets.add(hash_id(salt, token))
        wmi = token[:3]
        wmi_counts[wmi] += 1
        oem_counts[wmi_to_oem(wmi)] += 1
        yr = VIN_YEAR_MAP.get(token[9])
        if yr:
            year_counts[yr] += 1

    for p in scan_list:
        if not p.is_file():
            continue
        ext = p.suffix.lower()
        name_low = p.name.lower()
        fkey = hash_id(salt, str(p.parent))
        file_is_sim = bool(SIM_TEXT_RE.search(p.name) or "sim" in p.parent.name.lower().split("-"))
        if file_is_sim:
            folder_is_sim.add(fkey)

        # Consent / privacy records
        if any(k in name_low for k in ("consent", "dpdp", "gdpr", "redaction", "anonymiz")):
            consent_files += 1
            categories_hit.add("consent_compliance")

        # car-use signed manifest
        if name_low == "manifest.json" or name_low.endswith(".manifest.json"):
            m = inspect_car_use_manifest(p)
            if m["valid_schema"]:
                manifests_found += 1
                categories_hit.add("provenance_manifests")
                if m["has_ed25519_sig"]:
                    manifests_signed += 1
                chunks_checked += m["chunks_checked"]
                chunks_verified += m["chunks_verified"]
                if m["is_simulated"]:
                    file_is_sim = True
                    folder_is_sim.add(fkey)
                if m["wmi"]:
                    wmi_counts[m["wmi"]] += 1
                    oem_counts[wmi_to_oem(m["wmi"])] += 1
                if m["model_year"]:
                    year_counts[m["model_year"]] += 1
                if m["asset_key"]:
                    if is_plausible_vin(m["asset_key"]):
                        raw_vin_files += 1
                        record_vin_like(m["asset_key"], file_is_sim)
                    else:
                        (sim_assets if file_is_sim else real_assets).add(hash_id(salt, m["asset_key"]))
            continue

        # car-use audit.jsonl
        if name_low == "audit.jsonl" or name_low.endswith("_audit.jsonl"):
            a = inspect_audit_jsonl(p, max_rows=row_cap)
            if a["entries"] > 0:
                audit_files += 1
                audit_entries += a["entries"]
                categories_hit.add("agent_audit_logs")
                if a["chain_present"] and a["chain_intact"]:
                    audit_chains_intact += 1
                audit_unsafe_events += a["unsafe_or_write_events"]
                if a["is_simulated"]:
                    file_is_sim = True
                    folder_is_sim.add(fkey)
                record_ts(a["min_ts"], fkey)
                record_ts(a["max_ts"], fkey)
            continue

        # Video files
        if ext in {".mp4", ".mov", ".m4v", ".mkv", ".avi", ".webm", ".ts"}:
            video_files += 1
            video_bytes += p.stat().st_size
            categories_hit.add("paired_video")
            folder_video_files[fkey] += 1
            if ext in {".mp4", ".mov", ".m4v"}:
                vm = parse_mp4_metadata(p)
                if vm["duration_sec"]:
                    video_duration_sec += vm["duration_sec"]
                    folder_video_sec[fkey] += vm["duration_sec"]
                if vm["width"] and vm["height"]:
                    video_resolutions[f"{vm['width']}x{vm['height']}"] += 1
            continue

        # DBC map files
        if ext == ".dbc":
            protocols.add("CAN/DBC")
            categories_hit.add("raw_can_bus")
            try:
                with p.open("r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        if line.startswith("BO_ "):
                            dbc_messages += 1
                        elif line.lstrip().startswith("SG_ "):
                            dbc_signals += 1
            except OSError:
                pass
            continue

        # Raw CAN logs (.asc, .trc, .candump, .blf, .mf4, .mdf)
        if ext in {".asc", ".trc", ".candump", ".blf", ".mf4", ".mdf"}:
            protocols.add("Raw CAN")
            categories_hit.add("raw_can_bus")
            folder_has_telemetry.add(fkey)
            folder_episode_parts[fkey].add("01_bus")
            if ext in {".asc", ".trc", ".candump"}:
                ts_vals: list[float] = []
                try:
                    with p.open("r", encoding="utf-8", errors="replace") as f:
                        for idx, line in enumerate(f):
                            if row_cap is not None and idx >= row_cap:
                                break
                            parts = line.split()
                            if not parts:
                                continue
                            # candump: (1700000000.123) can0 1A0#11223344
                            if parts[0].startswith("(") and parts[0].endswith(")"):
                                ts = parse_timestamp(parts[0][1:-1])
                                if ts:
                                    ts_vals.append(ts)
                                    record_ts(ts, fkey)
                                if len(parts) >= 3 and "#" in parts[2]:
                                    cid = parts[2].split("#", 1)[0].upper()
                                    can_ids.add(cid)
                                    can_frames += 1
                                    if len(cid) == 8:
                                        protocols.add("SAE J1939")
                                        categories_hit.add("j1939_heavy")
                                        j1939_pgns.add(cid[2:6])
                            else:
                                # Vector ASC: 0.001234 1 1A0 Rx d 8 ...
                                try:
                                    t_rel = float(parts[0])
                                    if len(parts) >= 3 and re.match(r"^[0-9A-Fa-f]{2,8}x?$", parts[2]):
                                        cid = parts[2].rstrip("xX").upper()
                                        can_ids.add(cid)
                                        can_frames += 1
                                        ts_vals.append(t_rel)
                                        if len(cid) == 8:
                                            protocols.add("SAE J1939")
                                            categories_hit.add("j1939_heavy")
                                            j1939_pgns.add(cid[2:6])
                                except ValueError:
                                    continue
                except OSError:
                    pass
                if len(ts_vals) >= 2:
                    dur = max(ts_vals) - min(ts_vals)
                    if dur > 0.1:
                        total_telemetry_duration_sec += dur
                        sample_rates_hz.append(len(ts_vals) / dur)
            continue

        # Aftermarket ECU logs (.msl, .mlg, .ini, .ld, .xrk, .hlg, .llgx)
        if ext in {".msl", ".mlg", ".ini", ".ld", ".ldx", ".xrk", ".drk", ".hlg", ".llgx"}:
            ecu_files += 1
            protocols.add("Aftermarket ECU")
            categories_hit.add("aftermarket_ecu")
            if ext == ".msl":
                folder_has_telemetry.add(fkey)
                folder_episode_parts[fkey].add("01_bus")
                try:
                    with p.open("r", encoding="utf-8", errors="replace") as f:
                        header_cols: list[str] = []
                        t_vals: list[float] = []
                        for idx, line in enumerate(f):
                            if row_cap is not None and idx >= row_cap:
                                break
                            if idx < 4 and ("\t" in line) and ("Time" in line or "RPM" in line):
                                header_cols = [c.strip() for c in line.split("\t") if c.strip()]
                                signal_names.update(header_cols[:40])
                                continue
                            if header_cols:
                                parts = line.split("\t")
                                if parts:
                                    try:
                                        t_vals.append(float(parts[0]))
                                        telemetry_rows += 1
                                    except ValueError:
                                        pass
                        if len(t_vals) >= 2 and (t_vals[-1] - t_vals[0]) > 0.1:
                            dur = t_vals[-1] - t_vals[0]
                            total_telemetry_duration_sec += dur
                            sample_rates_hz.append(len(t_vals) / dur)
                except OSError:
                    pass
            continue

        # Tabular / structured data (.csv, .tsv, .jsonl, .ndjson, .json)
        if ext in {".csv", ".tsv", ".jsonl", ".ndjson", ".json"}:
            file_has_vin = False
            file_has_gps = False
            ts_list: list[float] = []
            local_rows = 0

            if ext in {".csv", ".tsv"}:
                delim = "\t" if ext == ".tsv" else ","
                try:
                    with p.open("r", encoding="utf-8", errors="replace", newline="") as f:
                        reader = csv.DictReader(f, delimiter=delim)
                        cols = list(reader.fieldnames or [])
                        if cols:
                            tags = classify_columns(cols)
                            if "gps_pii" in tags:
                                file_has_gps = True
                            if "decoded_controls" in tags:
                                categories_hit.add("decoded_controls")
                                protocols.add("Decoded CAN / opendbc")
                                for c in cols:
                                    if any(h in c.lower() for h in CONTROL_SIGNAL_HINTS):
                                        control_signals.add(c.strip())
                            if "j1939_heavy" in tags:
                                categories_hit.add("j1939_heavy")
                                protocols.add("SAE J1939")
                            if "aftermarket_ecu" in tags:
                                categories_hit.add("aftermarket_ecu")
                                protocols.add("Aftermarket ECU")
                            if "obd_diagnostics" in tags:
                                categories_hit.add("obd_diagnostics")
                                protocols.add("OBD-II")
                            if "raw_can_bus" in tags:
                                categories_hit.add("raw_can_bus")
                                protocols.add("Raw CAN")
                            if "ep_context" in tags:
                                folder_episode_parts[fkey].add("02_context")
                            if "ep_diagnosis" in tags:
                                folder_episode_parts[fkey].add("04_diagnosis")
                            if "ep_fix" in tags:
                                folder_episode_parts[fkey].add("05_fix")
                            if "ep_outcome" in tags:
                                folder_episode_parts[fkey].add("06_outcome")
                            for c in cols:
                                cl = c.strip()
                                if cl and not any(g in cl.lower() for g in GPS_PII_HINTS) and "vin" not in cl.lower():
                                    signal_names.add(cl)

                            ts_col = next((c for c in cols if c.lower() in {"ts", "utc", "timestamp", "time", "time_utc", "t", "datetime"}), None)
                            vin_col = next((c for c in cols if c.lower() in {"vin", "vehicle_vin"}), None)
                            asset_col = next((c for c in cols if c.lower() in {"asset_id", "vehicle_id", "machine_id", "car_id", "unit_id"}), None)
                            can_col = next((c for c in cols if c.lower() in {"can_id", "arb_id", "arbitration_id", "id_hex"}), None)
                            pgn_col = next((c for c in cols if c.lower() in {"pgn", "j1939_pgn"}), None)
                            dtc_col = next((c for c in cols if any(k in c.lower() for k in ("dtc", "fault_code", "code", "spn"))), None)

                            for idx, row in enumerate(reader):
                                if row_cap is not None and idx >= row_cap:
                                    break
                                local_rows += 1
                                row_joined = " ".join(str(v) for v in row.values() if v)
                                if idx < 5 and SIM_TEXT_RE.search(row_joined):
                                    file_is_sim = True
                                    folder_is_sim.add(fkey)
                                if ts_col and row.get(ts_col):
                                    ts = parse_timestamp(row[ts_col])
                                    if ts is not None:
                                        ts_list.append(ts)
                                        record_ts(ts, fkey)
                                if vin_col and row.get(vin_col):
                                    cand = str(row[vin_col]).strip().upper()
                                    if is_plausible_vin(cand):
                                        file_has_vin = True
                                        record_vin_like(cand, file_is_sim)
                                elif asset_col and row.get(asset_col):
                                    val = str(row[asset_col]).strip()
                                    if val:
                                        (sim_assets if file_is_sim else real_assets).add(hash_id(salt, val))
                                if can_col and row.get(can_col):
                                    can_ids.add(str(row[can_col]).strip().upper())
                                    can_frames += 1
                                if pgn_col and row.get(pgn_col):
                                    j1939_pgns.add(str(row[pgn_col]).strip().upper())
                                if dtc_col and row.get(dtc_col):
                                    for m in DTC_RE.findall(str(row[dtc_col])):
                                        dtcs.add(m.upper())
                                        folder_episode_parts[fkey].add("03_fault")
                                # Quick VIN scan on first 10 rows to flag accidental PII
                                if idx < 10 and not file_has_vin:
                                    for m in VIN_RE.findall(row_joined):
                                        if is_plausible_vin(m):
                                            file_has_vin = True
                                            record_vin_like(m, file_is_sim)
                                            break
                except OSError:
                    pass

                if local_rows > 0:
                    telemetry_rows += local_rows
                    if any(t in categories_hit for t in ("obd_diagnostics", "raw_can_bus", "decoded_controls", "j1939_heavy", "aftermarket_ecu")):
                        folder_has_telemetry.add(fkey)
                        folder_episode_parts[fkey].add("01_bus")
                    if len(ts_list) >= 2:
                        dur = max(ts_list) - min(ts_list)
                        if dur > 0.1:
                            total_telemetry_duration_sec += dur
                            sample_rates_hz.append(len(ts_list) / dur)

            elif ext in {".jsonl", ".ndjson"}:
                try:
                    with p.open("r", encoding="utf-8", errors="replace") as f:
                        for idx, line in enumerate(f):
                            if row_cap is not None and idx >= row_cap:
                                break
                            line = line.strip()
                            if not line:
                                continue
                            try:
                                obj = json.loads(line)
                            except Exception:
                                continue
                            if not isinstance(obj, dict):
                                continue
                            local_rows += 1
                            if idx < 5:
                                tags = classify_columns(list(obj.keys()))
                                if "gps_pii" in tags:
                                    file_has_gps = True
                                if "decoded_controls" in tags:
                                    categories_hit.add("decoded_controls")
                                    protocols.add("Decoded CAN / opendbc")
                                if "j1939_heavy" in tags:
                                    categories_hit.add("j1939_heavy")
                                    protocols.add("SAE J1939")
                                if "obd_diagnostics" in tags:
                                    categories_hit.add("obd_diagnostics")
                                    protocols.add("OBD-II")
                                if "raw_can_bus" in tags:
                                    categories_hit.add("raw_can_bus")
                                    protocols.add("Raw CAN")
                                if "ep_context" in tags:
                                    folder_episode_parts[fkey].add("02_context")
                                if "ep_diagnosis" in tags:
                                    folder_episode_parts[fkey].add("04_diagnosis")
                                if "ep_fix" in tags:
                                    folder_episode_parts[fkey].add("05_fix")
                                if "ep_outcome" in tags:
                                    folder_episode_parts[fkey].add("06_outcome")
                                if SIM_TEXT_RE.search(line):
                                    file_is_sim = True
                                    folder_is_sim.add(fkey)
                            ts = parse_timestamp(obj.get("ts") or obj.get("timestamp") or obj.get("utc"))
                            if ts is not None:
                                ts_list.append(ts)
                                record_ts(ts, fkey)
                            for m in DTC_RE.findall(line):
                                dtcs.add(m.upper())
                                folder_episode_parts[fkey].add("03_fault")
                            if idx < 10:
                                for m in VIN_RE.findall(line):
                                    if is_plausible_vin(m):
                                        file_has_vin = True
                                        record_vin_like(m, file_is_sim)
                                        break
                except OSError:
                    pass
                if local_rows > 0:
                    telemetry_rows += local_rows
                    folder_has_telemetry.add(fkey)
                    folder_episode_parts[fkey].add("01_bus")
                    if len(ts_list) >= 2:
                        dur = max(ts_list) - min(ts_list)
                        if dur > 0.1:
                            total_telemetry_duration_sec += dur
                            sample_rates_hz.append(len(ts_list) / dur)

            elif ext == ".json":
                try:
                    raw = p.read_text(encoding="utf-8", errors="replace")
                    obj = json.loads(raw)
                except Exception:
                    obj = None
                if obj is not None:
                    if SIM_TEXT_RE.search(raw[:4000]):
                        file_is_sim = True
                        folder_is_sim.add(fkey)
                    for m in DTC_RE.findall(raw[:16000]):
                        dtcs.add(m.upper())
                        folder_episode_parts[fkey].add("03_fault")
                    for m in VIN_RE.findall(raw[:16000]):
                        if is_plausible_vin(m):
                            file_has_vin = True
                            record_vin_like(m, file_is_sim)
                    if isinstance(obj, dict):
                        tags = classify_columns(list(obj.keys()))
                        if "gps_pii" in tags:
                            file_has_gps = True
                        if "ep_context" in tags:
                            folder_episode_parts[fkey].add("02_context")
                        if "ep_diagnosis" in tags:
                            folder_episode_parts[fkey].add("04_diagnosis")
                        if "ep_fix" in tags:
                            folder_episode_parts[fkey].add("05_fix")
                        if "ep_outcome" in tags:
                            folder_episode_parts[fkey].add("06_outcome")
                        # CarsBench run detection
                        if "results" in obj and "summary" in obj and isinstance(obj["results"], list):
                            categories_hit.add("agent_audit_logs")
                            bench_runs += 1
                            bench_tasks += len(obj["results"])
                            for item in obj["results"]:
                                if isinstance(item, dict) and item.get("task"):
                                    sim_assets.add(hash_id(salt, f"bench:{item['task']}"))
                            file_is_sim = True
                            folder_is_sim.add(fkey)

            if file_has_vin:
                raw_vin_files += 1
            if file_has_gps:
                raw_gps_files += 1

        if file_is_sim:
            sim_files += 1
        else:
            real_files += 1

    # Compute multimodal video sync
    synced_video_files = 0
    synced_video_sec = 0.0
    for fkey, vcount in folder_video_files.items():
        if fkey in folder_has_telemetry:
            synced_video_files += vcount
            synced_video_sec += folder_video_sec.get(fkey, 0.0)

    # Compute 6-part fault episode completeness across folders
    episodes_any_fault = 0
    episodes_bus_plus_fault = 0
    episodes_with_diagnosis = 0
    episodes_complete_6of6 = 0
    for fkey, parts in folder_episode_parts.items():
        if "03_fault" in parts:
            episodes_any_fault += 1
            if "01_bus" in parts:
                episodes_bus_plus_fault += 1
            if "04_diagnosis" in parts:
                episodes_with_diagnosis += 1
            if {"01_bus", "02_context", "03_fault", "04_diagnosis", "05_fix", "06_outcome"}.issubset(parts):
                episodes_complete_6of6 += 1
    if episodes_bus_plus_fault > 0 and (episodes_with_diagnosis > 0 or episodes_complete_6of6 > 0):
        categories_hit.add("fault_episodes")
    if len(control_signals) >= 2 and total_telemetry_duration_sec > 0:
        categories_hit.add("operator_trajectories")

    # Auto-detect machine class if requested
    resolved_class = machine_class
    if resolved_class == "auto":
        if "j1939_heavy" in categories_hit and "obd_diagnostics" in categories_hit:
            resolved_class = "mixed"
        elif "j1939_heavy" in categories_hit:
            resolved_class = "commercial_truck"
        elif "aftermarket_ecu" in categories_hit:
            resolved_class = "motorsport_ecu"
        elif "obd_diagnostics" in categories_hit or "decoded_controls" in categories_hit or "raw_can_bus" in categories_hit:
            resolved_class = "passenger_car"
        else:
            resolved_class = "mixed"

    epistemic = "estimated" if sampled or mode == "simple" else "verified"
    scale = (total_files_on_disk / len(scan_list)) if (sampled and len(scan_list) > 0) else 1.0

    median_hz = round(statistics.median(sample_rates_hz), 2) if sample_rates_hz else None
    telemetry_hours = round((total_telemetry_duration_sec * scale) / 3600.0, 3) if total_telemetry_duration_sec > 0 else None
    video_hours = round((video_duration_sec * scale) / 3600.0, 3) if video_duration_sec > 0 else None
    synced_video_hours = round((synced_video_sec * scale) / 3600.0, 3) if synced_video_sec > 0 else (0.0 if video_files > 0 else None)
    video_sync_share = round(synced_video_files / video_files, 3) if video_files > 0 else None

    total_classified = real_files + sim_files
    real_share = round(real_files / total_classified, 3) if total_classified > 0 else None

    return {
        "schema_version": VERSION,
        "label": label,
        "machine_class": resolved_class,
        "mode": mode,
        "epistemic_label": epistemic,
        "files_total": total_files_on_disk,
        "files_scanned": len(scan_list),
        "bytes_total": total_bytes_on_disk,
        "span": {
            "first": fmt_date(all_ts_min),
            "last": fmt_date(all_ts_max),
        },
        "real_vs_simulated": {
            "real_files": real_files,
            "simulated_files": sim_files,
            "real_file_share": real_share,
            "distinct_real_assets": len(real_assets),
            "distinct_simulated_assets": len(sim_assets),
        },
        "fleet_diversity": {
            "distinct_wmi_count": len(wmi_counts),
            "oem_groups": dict(oem_counts.most_common(20)),
            "model_years": {str(k): v for k, v in sorted(year_counts.items())},
        },
        "protocols": sorted(protocols),
        "categories_detected": sorted(categories_hit),
        "telemetry": {
            "rows_counted": int(round(telemetry_rows * scale)),
            "can_frames_counted": int(round(can_frames * scale)),
            "unique_can_ids": len(can_ids),
            "unique_j1939_pgns": len(j1939_pgns),
            "unique_signal_columns": len(signal_names),
            "control_signals_detected": sorted(control_signals)[:30],
            "median_sample_rate_hz": median_hz,
            "telemetry_hours": telemetry_hours,
            "dbc_messages": dbc_messages,
            "dbc_signals": dbc_signals,
            "ecu_log_files": ecu_files,
        },
        "video": {
            "video_files": int(round(video_files * scale)),
            "video_bytes": int(round(video_bytes * scale)),
            "video_hours": video_hours,
            "synced_video_files": int(round(synced_video_files * scale)),
            "synced_video_hours": synced_video_hours,
            "video_sync_share": video_sync_share,
            "resolutions": dict(video_resolutions.most_common(10)),
        },
        "fault_episodes": {
            "unique_dtcs_observed": len(dtcs),
            "sessions_with_fault": episodes_any_fault,
            "sessions_bus_plus_fault": episodes_bus_plus_fault,
            "sessions_with_diagnosis": episodes_with_diagnosis,
            "complete_6of6_episodes": episodes_complete_6of6,
        },
        "provenance_and_safety": {
            "manifests_found": manifests_found,
            "manifests_ed25519_signed": manifests_signed,
            "manifest_chunks_checked": chunks_checked,
            "manifest_chunks_verified": chunks_verified,
            "audit_files": audit_files,
            "audit_entries": audit_entries,
            "audit_chains_intact": audit_chains_intact,
            "audit_unsafe_or_write_events": audit_unsafe_events,
            "bench_runs": bench_runs,
            "bench_tasks": bench_tasks,
        },
        "privacy_hygiene": {
            "raw_vin_files_detected": raw_vin_files,
            "raw_gps_files_detected": raw_gps_files,
            "consent_records_found": consent_files,
            "needs_vin_stripping": raw_vin_files > 0,
            "needs_gps_coarsening": raw_gps_files > 0,
            "needs_video_blurring": video_files > 0,
        },
    }


def validate_no_leaks(obj: Any) -> None:
    """Strict allowlist guard: fails loudly if any VIN, path, or email appears in emitted output."""
    text = json.dumps(obj, ensure_ascii=False) if not isinstance(obj, str) else obj
    if ABS_PATH_RE.search(text):
        raise RuntimeError("Privacy guard triggered: absolute file path detected in output.")
    if EMAIL_RE.search(text):
        raise RuntimeError("Privacy guard triggered: email address detected in output.")
    for m in VIN_RE.findall(text):
        if is_plausible_vin(m):
            raise RuntimeError("Privacy guard triggered: plausible 17-char VIN detected in output.")


def human_bytes(n: int) -> str:
    val = float(n)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024 or u == "TB":
            return f"{val:.1f} {u}" if u != "B" else f"{int(val)} B"
        val /= 1024
    return f"{n} B"


def pct(x: float | None) -> str:
    return "n/a" if x is None else f"{x * 100:.1f}%"


def num(x: int | float | None, suffix: str = "") -> str:
    if x is None:
        return "n/a"
    if isinstance(x, float):
        return f"{x:,.2f}{suffix}"
    return f"{x:,}{suffix}"


def build_lab_readiness(agg: dict[str, Any]) -> list[dict[str, str]]:
    """Map audited metrics onto the 4 commercial AI-lab physical data buckets."""
    out = []
    # 1. Fault episodes
    fe = agg["fault_episodes"]
    if fe["complete_6of6_episodes"] >= 25:
        st, note = "ready", f"{fe['complete_6of6_episodes']} complete 6/6 fault-to-fix episodes verified."
    elif fe["sessions_bus_plus_fault"] > 0:
        st = "needs_enrichment"
        note = (
            f"{fe['sessions_bus_plus_fault']} bus+fault sessions found, but only "
            f"{fe['complete_6of6_episodes']} include full diagnosis + work order + post-fix outcome."
        )
    else:
        st, note = "insufficient_volume", "No bus+fault episodes detected yet; capture DTCs + freeze frames + mechanic work orders."
    out.append({"product": "Fault Episodes (6-part)", "readiness": st, "assessment": note})

    # 2. Telemetry-paired video
    v = agg["video"]
    if v["synced_video_files"] > 0 and not agg["privacy_hygiene"]["needs_vin_stripping"]:
        st = "needs_redaction" if v["video_files"] > 0 else "ready"
        note = (
            f"{v['synced_video_files']} synced video files ({num(v['synced_video_hours'], ' h')}, "
            f"{pct(v['video_sync_share'])} of video paired with bus). Verify face/plate blurring before licensing."
        )
    elif v["video_files"] > 0:
        st = "needs_enrichment"
        note = f"{v['video_files']} video files found, but UTC bus-telemetry pairing is missing or unverified."
    else:
        st, note = "not_present", "No telemetry-paired video detected on disk."
    out.append({"product": "Telemetry-Paired Video", "readiness": st, "assessment": note})

    # 3. Operator trajectories
    t = agg["telemetry"]
    if len(t["control_signals_detected"]) >= 3 and (t["telemetry_hours"] or 0) >= 1.0:
        hz = t["median_sample_rate_hz"]
        st = "ready" if (hz is not None and hz >= 10) else "needs_enrichment"
        note = (
            f"{len(t['control_signals_detected'])} control channels ({', '.join(t['control_signals_detected'][:6])}), "
            f"{num(t['telemetry_hours'], ' h')}, median {num(hz, ' Hz')}."
        )
    else:
        st, note = "insufficient_volume", "Need decoded steering/brake/pedal or crane joystick/LMI channels at >=10 Hz."
    out.append({"product": "Operator Trajectories", "readiness": st, "assessment": note})

    # 4. RL & Benchmark environments
    ps = agg["provenance_and_safety"]
    if ps["audit_files"] > 0 or ps.get("bench_runs", 0) > 0 or agg["real_vs_simulated"]["distinct_simulated_assets"] > 0:
        st = "ready" if ps["audit_unsafe_or_write_events"] == 0 else "needs_review"
        note = (
            f"{ps['audit_files']} audit chains ({ps['audit_entries']} calls, "
            f"{ps['audit_unsafe_or_write_events']} write/unsafe events), "
            f"{ps.get('bench_runs', 0)} CarsBench runs ({ps.get('bench_tasks', 0)} task evals), "
            f"{fe['unique_dtcs_observed']} unique DTCs for deterministic log-graded evals."
        )
    else:
        st, note = "not_present", "No car-use audit.jsonl or CarsBench runs found in this export."
    out.append({"product": "RL & Benchmark Environments", "readiness": st, "assessment": note})

    return out


def cmd_scan(args: argparse.Namespace) -> None:
    out_dir = Path(args.out)
    sources_dir = out_dir / "sources"
    sources_dir.mkdir(parents=True, exist_ok=True)

    label = validate_label(args.label)
    if args.machine_class not in ALLOWED_CLASSES:
        raise SystemExit(f"Invalid --machine-class {args.machine_class!r}. Allowed: {sorted(ALLOWED_CLASSES)}")
    salt, salt_mode = load_or_create_salt(out_dir, args.link_salt)

    res = scan_source(
        root=Path(args.path),
        label=label,
        machine_class=args.machine_class,
        mode=args.mode,
        sample_files=args.sample_files,
        sample_rows=args.sample_rows,
        salt=salt,
    )
    res["link_salt_mode"] = salt_mode
    validate_no_leaks(res)

    slug = re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-") or "source"
    dest = sources_dir / f"{slug}.json"
    dest.write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    print(
        f"Scanned {label}: {res['files_total']} files ({human_bytes(res['bytes_total'])}), "
        f"{res['real_vs_simulated']['distinct_real_assets']} real assets, "
        f"{res['real_vs_simulated']['distinct_simulated_assets']} simulated assets, "
        f"{res['telemetry']['rows_counted']:,} telemetry rows, "
        f"{res['telemetry']['can_frames_counted']:,} CAN frames, "
        f"{res['video']['video_files']} videos -> {dest.name}"
    )


def cmd_status(args: argparse.Namespace) -> None:
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    status_file = out_dir / "status.json"
    st = json.loads(status_file.read_text(encoding="utf-8")) if status_file.exists() else {"categories": {}, "connectors": {}}

    valid_cats = {c["id"] for c in SOURCES_SPEC["categories"]}
    valid_conns = {c for grp in SOURCES_SPEC["connector_groups"].values() for c in grp}

    for item in args.category or []:
        if "=" not in item:
            raise SystemExit(f"Expected category=status, got {item!r}")
        k, v = item.split("=", 1)
        k, v = k.strip(), v.strip()
        if k not in valid_cats:
            raise SystemExit(f"Unknown category {k!r}. Valid: {sorted(valid_cats)}")
        if v not in ALLOWED_STATUSES or v == "inspected":
            raise SystemExit(f"Invalid status {v!r} for {k!r} (inspected comes from scan only).")
        st["categories"][k] = v

    for item in args.connector or []:
        if "=" not in item:
            raise SystemExit(f"Expected Connector=status, got {item!r}")
        k, v = item.split("=", 1)
        k, v = k.strip(), v.strip()
        if k not in valid_conns:
            raise SystemExit(f"Unknown connector {k!r}. See docs/sources.json.")
        if v not in ALLOWED_STATUSES or v == "inspected":
            raise SystemExit(f"Invalid status {v!r} for {k!r}.")
        st["connectors"][k] = v

    validate_no_leaks(st)
    status_file.write_text(json.dumps(st, indent=2) + "\n", encoding="utf-8")
    print(f"Updated status.json ({len(st['categories'])} categories, {len(st['connectors'])} connectors).")


def cmd_report(args: argparse.Namespace) -> None:
    out_dir = Path(args.out)
    sources_dir = out_dir / "sources"
    source_files = sorted(sources_dir.glob("*.json")) if sources_dir.exists() else []
    if not source_files:
        raise SystemExit(f"No scanned sources found in {sources_dir}. Run `scan` first.")

    sources = [json.loads(p.read_text(encoding="utf-8")) for p in source_files]
    status_file = out_dir / "status.json"
    owner_status = json.loads(status_file.read_text(encoding="utf-8")) if status_file.exists() else {"categories": {}, "connectors": {}}

    org = validate_label(args.org) if args.org else "unspecified"
    dream_text = None
    if not args.no_dream and args.dream:
        if ABS_PATH_RE.search(args.dream) or EMAIL_RE.search(args.dream):
            raise SystemExit("Dream pitch must not contain file paths or email addresses.")
        dream_text = args.dream.strip()

    # Aggregate across sources
    agg_oem: Counter[str] = Counter()
    agg_years: Counter[str] = Counter()
    agg_protocols: set[str] = set()
    agg_cats: dict[str, int] = Counter()
    agg_controls: set[str] = set()
    agg_res: Counter[str] = Counter()
    hz_vals: list[float] = []
    first_dates: list[str] = []
    last_dates: list[str] = []

    for s in sources:
        for k, v in s["fleet_diversity"]["oem_groups"].items():
            agg_oem[k] += v
        for k, v in s["fleet_diversity"]["model_years"].items():
            agg_years[k] += v
        agg_protocols.update(s["protocols"])
        for c in s["categories_detected"]:
            agg_cats[c] += 1
        agg_controls.update(s["telemetry"]["control_signals_detected"])
        for k, v in s["video"]["resolutions"].items():
            agg_res[k] += v
        if s["telemetry"]["median_sample_rate_hz"] is not None:
            hz_vals.append(s["telemetry"]["median_sample_rate_hz"])
        if s["span"]["first"]:
            first_dates.append(s["span"]["first"])
        if s["span"]["last"]:
            last_dates.append(s["span"]["last"])

    total_v_files = sum(s["video"]["video_files"] for s in sources)
    total_sv_files = sum(s["video"]["synced_video_files"] for s in sources)
    total_t_hours = sum(s["telemetry"]["telemetry_hours"] or 0.0 for s in sources)
    total_v_hours = sum(s["video"]["video_hours"] or 0.0 for s in sources)
    total_sv_hours = sum(s["video"]["synced_video_hours"] or 0.0 for s in sources)
    total_real_files = sum(s["real_vs_simulated"]["real_files"] for s in sources)
    total_sim_files = sum(s["real_vs_simulated"]["simulated_files"] for s in sources)

    aggregate = {
        "sources_count": len(sources),
        "files_total": sum(s["files_total"] for s in sources),
        "bytes_total": sum(s["bytes_total"] for s in sources),
        "span": {
            "first": min(first_dates) if first_dates else None,
            "last": max(last_dates) if last_dates else None,
        },
        "real_vs_simulated": {
            "real_files": total_real_files,
            "simulated_files": total_sim_files,
            "real_file_share": round(total_real_files / (total_real_files + total_sim_files), 3) if (total_real_files + total_sim_files) else None,
            "distinct_real_assets": sum(s["real_vs_simulated"]["distinct_real_assets"] for s in sources),
            "distinct_simulated_assets": sum(s["real_vs_simulated"]["distinct_simulated_assets"] for s in sources),
        },
        "fleet_diversity": {
            "oem_groups": dict(agg_oem.most_common(25)),
            "model_years": dict(sorted(agg_years.items())),
        },
        "protocols": sorted(agg_protocols),
        "telemetry": {
            "rows_counted": sum(s["telemetry"]["rows_counted"] for s in sources),
            "can_frames_counted": sum(s["telemetry"]["can_frames_counted"] for s in sources),
            "unique_can_ids_sum": sum(s["telemetry"]["unique_can_ids"] for s in sources),
            "unique_j1939_pgns_sum": sum(s["telemetry"]["unique_j1939_pgns"] for s in sources),
            "control_signals_detected": sorted(agg_controls),
            "median_sample_rate_hz": round(statistics.median(hz_vals), 2) if hz_vals else None,
            "telemetry_hours": round(total_t_hours, 3) if total_t_hours > 0 else None,
            "dbc_messages": sum(s["telemetry"]["dbc_messages"] for s in sources),
            "dbc_signals": sum(s["telemetry"]["dbc_signals"] for s in sources),
            "ecu_log_files": sum(s["telemetry"]["ecu_log_files"] for s in sources),
        },
        "video": {
            "video_files": total_v_files,
            "video_bytes": sum(s["video"]["video_bytes"] for s in sources),
            "video_hours": round(total_v_hours, 3) if total_v_hours > 0 else None,
            "synced_video_files": total_sv_files,
            "synced_video_hours": round(total_sv_hours, 3) if total_sv_hours > 0 else (0.0 if total_v_files else None),
            "video_sync_share": round(total_sv_files / total_v_files, 3) if total_v_files else None,
            "resolutions": dict(agg_res.most_common(10)),
        },
        "fault_episodes": {
            "unique_dtcs_observed": sum(s["fault_episodes"]["unique_dtcs_observed"] for s in sources),
            "sessions_with_fault": sum(s["fault_episodes"]["sessions_with_fault"] for s in sources),
            "sessions_bus_plus_fault": sum(s["fault_episodes"]["sessions_bus_plus_fault"] for s in sources),
            "sessions_with_diagnosis": sum(s["fault_episodes"]["sessions_with_diagnosis"] for s in sources),
            "complete_6of6_episodes": sum(s["fault_episodes"]["complete_6of6_episodes"] for s in sources),
        },
        "provenance_and_safety": {
            "manifests_found": sum(s["provenance_and_safety"]["manifests_found"] for s in sources),
            "manifests_ed25519_signed": sum(s["provenance_and_safety"]["manifests_ed25519_signed"] for s in sources),
            "manifest_chunks_checked": sum(s["provenance_and_safety"]["manifest_chunks_checked"] for s in sources),
            "manifest_chunks_verified": sum(s["provenance_and_safety"]["manifest_chunks_verified"] for s in sources),
            "audit_files": sum(s["provenance_and_safety"]["audit_files"] for s in sources),
            "audit_entries": sum(s["provenance_and_safety"]["audit_entries"] for s in sources),
            "audit_chains_intact": sum(s["provenance_and_safety"]["audit_chains_intact"] for s in sources),
            "audit_unsafe_or_write_events": sum(s["provenance_and_safety"]["audit_unsafe_or_write_events"] for s in sources),
            "bench_runs": sum(s["provenance_and_safety"].get("bench_runs", 0) for s in sources),
            "bench_tasks": sum(s["provenance_and_safety"].get("bench_tasks", 0) for s in sources),
        },
        "privacy_hygiene": {
            "raw_vin_files_detected": sum(s["privacy_hygiene"]["raw_vin_files_detected"] for s in sources),
            "raw_gps_files_detected": sum(s["privacy_hygiene"]["raw_gps_files_detected"] for s in sources),
            "consent_records_found": sum(s["privacy_hygiene"]["consent_records_found"] for s in sources),
            "needs_vin_stripping": any(s["privacy_hygiene"]["needs_vin_stripping"] for s in sources),
            "needs_gps_coarsening": any(s["privacy_hygiene"]["needs_gps_coarsening"] for s in sources),
            "needs_video_blurring": any(s["privacy_hygiene"]["needs_video_blurring"] for s in sources),
        },
    }

    # Build complete 12-category status table (never drop any category)
    category_rows = []
    for c in SOURCES_SPEC["categories"]:
        cid = c["id"]
        if agg_cats[cid] > 0:
            category_rows.append({
                "category": cid,
                "label_text": c["label"],
                "status": "inspected",
                "sources": agg_cats[cid],
                "epistemic": "verified" if all(s["epistemic_label"] == "verified" for s in sources) else "estimated",
            })
        elif cid in owner_status.get("categories", {}):
            st_val = owner_status["categories"][cid]
            category_rows.append({
                "category": cid,
                "label_text": c["label"],
                "status": st_val,
                "sources": 0,
                "epistemic": "unknown" if st_val == "exists_inaccessible" else "self_reported",
            })
        else:
            category_rows.append({
                "category": cid,
                "label_text": c["label"],
                "status": "unknown",
                "sources": 0,
                "epistemic": "unknown",
            })

    # Connectors check
    connector_rows = []
    for grp, names in SOURCES_SPEC["connector_groups"].items():
        for cname in names:
            st_val = owner_status.get("connectors", {}).get(cname, "unknown")
            connector_rows.append({
                "group": grp,
                "connector": cname,
                "status": st_val,
                "epistemic": "unknown" if st_val in {"unknown", "exists_inaccessible"} else "self_reported",
            })

    lab_readiness = build_lab_readiness(aggregate)

    measure = {
        "tool": "measure-machine",
        "version": VERSION,
        "generated_at_utc": datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "organization": org,
        "privacy_contract": {
            "uploads": "none",
            "network_calls": 0,
            "excluded": [
                "raw_17char_vins",
                "raw_gps_coordinates",
                "file_or_folder_paths",
                "person_or_driver_names",
                "email_addresses",
                "raw_can_or_log_payloads",
            ],
        },
        "aggregate": aggregate,
        "lab_readiness": lab_readiness,
        "category_status": category_rows,
        "connectors": connector_rows,
        "sources": sources,
        "why_this_is_special": dream_text,
    }
    validate_no_leaks(measure)
    (out_dir / "measure.json").write_text(json.dumps(measure, indent=2) + "\n", encoding="utf-8")

    # Write flat CSV summary for lab intake spreadsheets
    csv_fields = [
        "organization", "label", "machine_class", "epistemic_label", "files_total", "bytes_total",
        "first_date", "last_date", "real_assets", "simulated_assets", "real_file_share",
        "protocols", "telemetry_rows", "can_frames", "unique_can_ids", "unique_j1939_pgns",
        "median_hz", "telemetry_hours", "video_files", "synced_video_files", "synced_video_hours",
        "unique_dtcs", "sessions_bus_plus_fault", "complete_6of6_episodes",
        "signed_manifests", "audit_entries", "unsafe_events",
        "raw_vin_files", "raw_gps_files", "consent_records",
    ]
    with (out_dir / "machine_dataset_summary.csv").open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=csv_fields)
        w.writeheader()
        for s in sources:
            w.writerow({
                "organization": org,
                "label": s["label"],
                "machine_class": s["machine_class"],
                "epistemic_label": s["epistemic_label"],
                "files_total": s["files_total"],
                "bytes_total": s["bytes_total"],
                "first_date": s["span"]["first"] or "",
                "last_date": s["span"]["last"] or "",
                "real_assets": s["real_vs_simulated"]["distinct_real_assets"],
                "simulated_assets": s["real_vs_simulated"]["distinct_simulated_assets"],
                "real_file_share": s["real_vs_simulated"]["real_file_share"] if s["real_vs_simulated"]["real_file_share"] is not None else "",
                "protocols": ";".join(s["protocols"]),
                "telemetry_rows": s["telemetry"]["rows_counted"],
                "can_frames": s["telemetry"]["can_frames_counted"],
                "unique_can_ids": s["telemetry"]["unique_can_ids"],
                "unique_j1939_pgns": s["telemetry"]["unique_j1939_pgns"],
                "median_hz": s["telemetry"]["median_sample_rate_hz"] if s["telemetry"]["median_sample_rate_hz"] is not None else "",
                "telemetry_hours": s["telemetry"]["telemetry_hours"] if s["telemetry"]["telemetry_hours"] is not None else "",
                "video_files": s["video"]["video_files"],
                "synced_video_files": s["video"]["synced_video_files"],
                "synced_video_hours": s["video"]["synced_video_hours"] if s["video"]["synced_video_hours"] is not None else "",
                "unique_dtcs": s["fault_episodes"]["unique_dtcs_observed"],
                "sessions_bus_plus_fault": s["fault_episodes"]["sessions_bus_plus_fault"],
                "complete_6of6_episodes": s["fault_episodes"]["complete_6of6_episodes"],
                "signed_manifests": s["provenance_and_safety"]["manifests_ed25519_signed"],
                "audit_entries": s["provenance_and_safety"]["audit_entries"],
                "unsafe_events": s["provenance_and_safety"]["audit_unsafe_or_write_events"],
                "raw_vin_files": s["privacy_hygiene"]["raw_vin_files_detected"],
                "raw_gps_files": s["privacy_hygiene"]["raw_gps_files_detected"],
                "consent_records": s["privacy_hygiene"]["consent_records_found"],
            })

    # Render report.md matching the October measure-* audit dossier format
    md: list[str] = [
        f"# Physical & machine data measurement — {org}",
        "",
        f"Produced locally with `measure-machine` {VERSION}. Counts and metadata only: no raw VINs, "
        "no raw GPS coordinates, no file paths, no person names, and no raw telemetry payloads. "
        "Unknown figures are shown as `n/a`, never `0`.",
        "",
        "## 1. Headline inventory",
        "",
        "| label | class | real assets | sim assets | real share | telemetry rows | CAN frames | hours | median Hz | videos (synced) | size | label |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---|---:|---|",
    ]
    for s in sources:
        v_str = f"{s['video']['video_files']} ({s['video']['synced_video_files']} synced)"
        md.append(
            f"| {s['label']} | {s['machine_class']} | {s['real_vs_simulated']['distinct_real_assets']} | "
            f"{s['real_vs_simulated']['distinct_simulated_assets']} | {pct(s['real_vs_simulated']['real_file_share'])} | "
            f"{s['telemetry']['rows_counted']:,} | {s['telemetry']['can_frames_counted']:,} | "
            f"{num(s['telemetry']['telemetry_hours'])} | {num(s['telemetry']['median_sample_rate_hz'])} | "
            f"{v_str} | {human_bytes(s['bytes_total'])} | {s['epistemic_label']} |"
        )

    md += [
        "",
        "## 2. AI lab packaging & readiness scorecard",
        "",
        "| commercial product | readiness | audit assessment |",
        "|---|---|---|",
    ]
    for lr in lab_readiness:
        md.append(f"| **{lr['product']}** | `{lr['readiness']}` | {lr['assessment']} |")

    md += [
        "",
        "## 3. Protocols, signal fidelity & fleet diversity",
        "",
        f"- **Protocols detected:** {', '.join(aggregate['protocols']) if aggregate['protocols'] else 'n/a'}",
        f"- **Date span (UTC):** {aggregate['span']['first'] or 'n/a'} → {aggregate['span']['last'] or 'n/a'}",
        f"- **Distinct real assets (salted):** {aggregate['real_vs_simulated']['distinct_real_assets']} "
        f"(simulated assets kept strictly separate: {aggregate['real_vs_simulated']['distinct_simulated_assets']})",
        f"- **Decoded control channels:** {', '.join(aggregate['telemetry']['control_signals_detected'][:20]) or 'none detected'}",
        f"- **Unique CAN IDs / J1939 PGNs:** {aggregate['telemetry']['unique_can_ids_sum']} CAN IDs · {aggregate['telemetry']['unique_j1939_pgns_sum']} J1939 PGNs",
        f"- **DBC definitions scanned:** {aggregate['telemetry']['dbc_messages']} messages / {aggregate['telemetry']['dbc_signals']} signals",
        f"- **OEM groups (from 3-char WMI only):** "
        + (", ".join(f"{k} ({v})" for k, v in aggregate["fleet_diversity"]["oem_groups"].items()) or "n/a"),
        f"- **Model years observed:** "
        + (", ".join(f"{k} ({v})" for k, v in aggregate["fleet_diversity"]["model_years"].items()) or "n/a"),
        "",
        "## 4. Fault-to-fix episodes, provenance & privacy hygiene",
        "",
        "| metric | value | notes |",
        "|---|---:|---|",
        f"| Unique DTCs observed | {aggregate['fault_episodes']['unique_dtcs_observed']} | OBD-II / J1939 fault codes |",
        f"| Bus + fault sessions | {aggregate['fault_episodes']['sessions_bus_plus_fault']} | telemetry paired with active fault codes |",
        f"| Complete 6/6 fault episodes | {aggregate['fault_episodes']['complete_6of6_episodes']} | Bus + Context + Fault + Diagnosis + Fix + Outcome |",
        f"| Ed25519 signed manifests | {aggregate['provenance_and_safety']['manifests_ed25519_signed']} / {aggregate['provenance_and_safety']['manifests_found']} | verified chunk hashes: {aggregate['provenance_and_safety']['manifest_chunks_verified']}/{aggregate['provenance_and_safety']['manifest_chunks_checked']} |",
        f"| Intact `audit.jsonl` chains | {aggregate['provenance_and_safety']['audit_chains_intact']} / {aggregate['provenance_and_safety']['audit_files']} | total calls: {aggregate['provenance_and_safety']['audit_entries']}, unsafe/write events: {aggregate['provenance_and_safety']['audit_unsafe_or_write_events']} |",
        f"| Raw 17-char VINs on disk | {aggregate['privacy_hygiene']['raw_vin_files_detected']} files | {'ACTION: strip VINs to asset IDs before delivery' if aggregate['privacy_hygiene']['needs_vin_stripping'] else 'clean'} |",
        f"| Raw GPS lat/lon on disk | {aggregate['privacy_hygiene']['raw_gps_files_detected']} files | {'ACTION: coarsen coordinates before delivery' if aggregate['privacy_hygiene']['needs_gps_coarsening'] else 'clean'} |",
        f"| Video files needing blur check | {aggregate['video']['video_files']} files | {'ACTION: verify face & license-plate blurring' if aggregate['privacy_hygiene']['needs_video_blurring'] else 'n/a'} |",
        f"| Consent records found | {aggregate['privacy_hygiene']['consent_records_found']} files | per-purpose owner consent |",
        "",
        "## 5. Twelve-category physical-AI checklist",
        "",
        "Every category is listed; none is dropped.",
        "",
        "| category | status | sources | label |",
        "|---|---|---:|---|",
    ]
    for r in category_rows:
        md.append(f"| {r['label_text']} | `{r['status']}` | {r['sources']} | {r['epistemic']} |")

    md += [
        "",
        "## 6. Telematics, OEM & shop connectors check",
        "",
        "| group | connector | status | label |",
        "|---|---|---|---|",
    ]
    for r in connector_rows:
        if r["status"] != "unknown":
            md.append(f"| {r['group']} | {r['connector']} | `{r['status']}` | {r['epistemic']} |")
    if not any(r["status"] != "unknown" for r in connector_rows):
        md.append("| *(all 42 connectors)* | *not yet recorded* | `unknown` | unknown |")

    if dream_text:
        md += [
            "",
            "## Why this is special *(owner pitch — not a measured metric)*",
            "",
            dream_text,
        ]

    md.append("")
    report_str = "\n".join(md)
    validate_no_leaks(report_str)
    (out_dir / "report.md").write_text(report_str, encoding="utf-8")
    print(f"Wrote {out_dir / 'measure.json'}, {out_dir / 'report.md'}, and {out_dir / 'machine_dataset_summary.csv'}")


def cmd_review(args: argparse.Namespace) -> None:
    out_dir = Path(args.out)
    mfile = out_dir / "measure.json"
    if not mfile.exists():
        raise SystemExit(f"No measure.json in {out_dir}. Run `report` first.")
    data = json.loads(mfile.read_text(encoding="utf-8"))
    validate_no_leaks(data)
    raw = mfile.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()[:16]
    print("=== PRIVACY & CONTENT REVIEW ===")
    print(f"Artifact digest (sha256): {digest}")
    print(f"Organization:             {data['organization']}")
    print(f"Sources included:         {[s['label'] for s in data['sources']]}")
    print(f"Real assets / Sim assets: {data['aggregate']['real_vs_simulated']['distinct_real_assets']} / {data['aggregate']['real_vs_simulated']['distinct_simulated_assets']}")
    print(f"Never collected:          {', '.join(data['privacy_contract']['excluded'])}")
    print("Privacy leak guard:       PASS (0 VINs, 0 file paths, 0 emails in output)")
    if (out_dir / ".state").exists():
        print("Reminder:                 Delete .state/ before sharing this output folder externally.")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="measure-machine", description="Privacy-preserving local audit for car, fleet, crane, ECU, and site data.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan", help="Measure one local folder or file")
    p_scan.add_argument("--out", required=True, help="Output directory (outside dataset)")
    p_scan.add_argument("--path", required=True, help="Path to local recording folder or export")
    p_scan.add_argument("--label", required=True, help="Short safe label (no paths, URLs, or person names)")
    p_scan.add_argument("--machine-class", default="auto", choices=sorted(ALLOWED_CLASSES))
    p_scan.add_argument("--mode", default="full", choices=("full", "simple"))
    p_scan.add_argument("--sample-files", type=int, default=200)
    p_scan.add_argument("--sample-rows", type=int, default=5000)
    p_scan.add_argument("--link-salt", default=None, help="Shared salt for cross-folder asset hashing")
    p_scan.set_defaults(func=cmd_scan)

    p_st = sub.add_parser("status", help="Record owner-reported categories and telematics connectors")
    p_st.add_argument("--out", required=True)
    p_st.add_argument("--category", action="append", help="category_id=status")
    p_st.add_argument("--connector", action="append", help="Connector Name=status")
    p_st.set_defaults(func=cmd_status)

    p_rep = sub.add_parser("report", help="Merge sources into measure.json, report.md, and machine_dataset_summary.csv")
    p_rep.add_argument("--out", required=True)
    p_rep.add_argument("--org", default="car-use")
    p_rep.add_argument("--dream", default=None, help="Short 'Why this is special' pitch paragraph")
    p_rep.add_argument("--no-dream", action="store_true")
    p_rep.set_defaults(func=cmd_report)

    p_rev = sub.add_parser("review", help="Print a privacy & field review before sharing with labs")
    p_rev.add_argument("--out", required=True)
    p_rev.set_defaults(func=cmd_review)

    args = ap.parse_args(argv)
    args.func(args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
