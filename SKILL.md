---
name: measure-machine
description: >-
  Measure and audit car, truck, crane, excavator, generator, motorsport ECU, and construction-site
  machine datasets locally on this machine and emit privacy-preserving lab-audit artifacts:
  `measure.json`, `report.md`, and `machine_dataset_summary.csv`. Counts vehicles/machines (salted
  asset hashes, never raw VINs), protocols (OBD-II, UDS, raw CAN/CAN-FD, opendbc decoded controls,
  SAE J1939/ISOBUS, aftermarket ECUs), sampling rates, telemetry-paired video sync, 6-part
  fault-to-fix episodes, Ed25519 provenance manifests, `audit.jsonl` safety chains, real vs.
  simulated split, and compliance/redaction readiness. Uploads nothing; makes no network calls;
  every material number carries an epistemic label (`verified`, `estimated`, `self_reported`,
  `unknown`, `not_applicable`). Use when asked to "measure our car data", "audit crane/fleet
  telemetry", "check what AI labs will buy", or "generate a physical-AI data audit dossier".
---

# measure-machine

Audits physical-machine datasets (cars, commercial fleets, cranes, excavators, generators,
motorsport ECUs, and multi-machine sites) **locally on this machine** so you can see exactly what
you have, verify provenance and privacy hygiene, and hand AI labs or data buyers a clean,
numbers-only audit dossier without leaking raw telemetry, VINs, GPS traces, or paths.

Part of the October `measure-*` family (`measure-data`, `measure-code`, `measure-disk`,
`measure-art`, `measure-studio`). **No network calls. Read-only. Zero uploads.**

`<skill-dir>` below is the folder holding this `SKILL.md`.

## Modes

| mode | what runs | time |
|---|---|---|
| `--mode full` (default) | scans every file, parses CSV/JSONL/CAN/J1939/ECU/video headers, verifies `car-use` manifests & `audit.jsonl` chains, computes exact frame rates, sync overlap, and fault-episode completeness | seconds to minutes |
| `--mode simple` | fast sampled pass (up to `--sample-files`, default `200`, and up to `--sample-rows`, default `5000` per log). Every scaled figure is labelled `estimated`. | seconds |

Always run `--mode full` unless the user explicitly asks for a quick look.

## Steps

1. **Pick an output folder outside the dataset**, e.g. `./measure-out/machine/`. Reuse one output
   folder across all sources for the same fleet/company so `report` merges everything cleanly.
2. **Walk through the 12 machine data categories and telematics connectors** in
   [`docs/sources.json`](docs/sources.json) and ask the owner which exist locally vs. in cloud
   portals (Samsara, Geotab, Cat VisionLink, Komtrax, Tekmetric, Shopmonkey, Cloudflare R2, etc.).
3. **Scan each local source** (car-use recording folders, CAN/J1939 exports, ECU logs, video
   folders, work-order CSVs, CarsBench / `audit.jsonl` directories):
   ```bash
   python3 <skill-dir>/scripts/measure_machine.py scan \
       --out ./measure-out/machine \
       --label "india-125-car-pilot" \
       --machine-class passenger_car \
       --path /path/to/recordings
   ```
   Supported `--machine-class` values: `passenger_car`, `commercial_truck`, `crane`, `excavator`,
   `generator`, `farm_isobus`, `motorsport_ecu`, `construction_site`, `mixed`, `auto` (default).
   Pass `--link-salt <random-hex>` if linking hashed assets/fault episodes across multiple folders
   (kept strictly local in `.state/`, never written to the report).
4. **Record categories & connectors not on disk** (never drop any of the 12 categories):
   ```bash
   python3 <skill-dir>/scripts/measure_machine.py status \
       --out ./measure-out/machine \
       --category fault_episodes=self_reported \
       --category consent_compliance=self_reported \
       --connector "Cat VisionLink=exists_inaccessible" \
       --connector "Samsara=confirmed_not_used"
   ```
   Allowed statuses: `inspected` (set automatically by measured sources only),
   `exists_inaccessible`, `self_reported`, `confirmed_not_used`, `unknown`.
5. **Generate the lab-ready audit dossier** (`measure.json`, `report.md`,
   `machine_dataset_summary.csv`):
   ```bash
   python3 <skill-dir>/scripts/measure_machine.py report \
       --out ./measure-out/machine \
       --org "car-use" \
       --dream "125 real multi-OEM cars captured via dedicated Pi OBD-II+CAN hardware with Ed25519 provenance."
   ```
   (`--no-dream` omits the short `"Why this is special"` pitch block.)
6. **Review every emitted field before sharing externally:**
   ```bash
   python3 <skill-dir>/scripts/measure_machine.py review --out ./measure-out/machine
   ```
   Delete `<out>/.state/` before zipping or emailing `measure.json`, `report.md`, and
   `machine_dataset_summary.csv` to an AI lab or broker.

## What gets measured (and why AI labs care)

1. **Real vs. Simulated Strict Separation:** Automatically detects `car-use --sim` / virtual vehicle
   markers (`(sim)`, `sim:`, known simulator VINs like `1G1PE5SB7F7000999`) so simulated sessions
   are **never** mixed into real-machine counts.
2. **Fleet & OEM Diversity (Privacy-Preserving):** Distinct salted asset count, WMI (first 3 chars
   of VIN — manufacturer only) and model year counts, machine classes. **Full VINs are NEVER
   written to any output.**
3. **Protocol & Signal Depth:** Counts frames/rows, unique CAN arbitration IDs, J1939 PGNs/SPNs,
   OBD-II PIDs, decoded control signals (steering, brake, throttle, wheel speed, blinkers, LMI/boom
   angle, hydraulics), ECU channels (AFR, boost, knock, RPM), effective sampling rate (Hz), and
   total telemetry hours.
4. **Multimodal Sync Audit ("Never Video Alone"):** Scans MP4/MOV/MKV/WebM headers for duration,
   resolution, and timestamps, then checks UTC overlap with bus telemetry in the same recording
   folder to measure `synced_video_hours` and `video_sync_share`.
5. **6-Part Fault-to-Fix Episode Census:** Checks each session/record against the 6 lab-grade
   episode components:
   - `01 Bus` (raw CAN / OBD / J1939 telemetry)
   - `02 Context` (speed/load/ambient/duty cycle/location region)
   - `03 Fault` (DTCs, DM1/DM2, MIL, freeze frames)
   - `04 Diagnosis` (technician or agent diagnosis notes)
   - `05 Fix` (work order, repair action, parts)
   - `06 Outcome` (post-fix verification / codes stayed clear)
6. **Provenance, Safety & Privacy Hygiene:**
   - Verifies `car-use` Ed25519 signed manifests (`manifest.json`) and SHA-256 chunk hashes.
   - Verifies `audit.jsonl` hash chains and flags any unsafe/write requests (`T1+`).
   - Flags raw PII risks before sharing with labs: raw 17-char VINs present on disk, raw GPS
     lat/lon columns present, unredacted video presence, and missing consent records.
7. **Lab Readiness & Packaging Scorecard:** Classifies readiness across the 4 high-value lab buyers'
   buckets (`Fault Episodes`, `Telemetry-Paired Video`, `Operator Trajectories`, `RL & Benchmark
   Environments`) with concrete gap actions.

## Hard rules

- **Read-only. Zero network calls. Zero uploads.**
- **Strict emission allowlist:** Never write raw file paths, folder paths, full 17-char VINs,
  license plates, raw GPS coordinates, driver/mechanic names, email addresses, or raw message/log
  lines into `measure.json`, `report.md`, or `machine_dataset_summary.csv`.
- **Honest epistemic labels:** Every material figure carries `verified`, `estimated`,
  `self_reported`, `unknown`, or `not_applicable`. An unknown metric is always `null` / `n/a`,
  never `0`.
- **Never conflate simulated data with real machines.**
