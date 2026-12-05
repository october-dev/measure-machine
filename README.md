# measure-machine

Agent skill (Claude Code, Codex, Grok, Antigravity, Cursor, October, and any agent with a shell):
audit car, truck, crane, excavator, generator, motorsport ECU, and construction-site datasets
locally and emit privacy-preserving lab-ready dossiers (`measure.json`, `report.md`,
`machine_dataset_summary.csv`).

Part of the October `measure-*` suite (`measure-data`, `measure-code`, `measure-disk`,
`measure-art`, `measure-studio`). **Read-only. Zero network calls. Zero dependencies.**

## Quick start

```bash
# 1. Scan one or more local folders (cars, cranes, ECU logs, paired video, CarsBench runs)
python3 scripts/measure_machine.py scan \
  --out ./measure-out \
  --label "real-cars-125" \
  --machine-class passenger_car \
  --path /path/to/car-recordings

python3 scripts/measure_machine.py scan \
  --out ./measure-out \
  --label "crane-j1939-pilot" \
  --machine-class crane \
  --path /path/to/crane-logs

# 2. Record any cloud portals / shop systems not exported locally
python3 scripts/measure_machine.py status \
  --out ./measure-out \
  --category consent_compliance=self_reported \
  --connector "Cat VisionLink=exists_inaccessible" \
  --connector "Tekmetric=self_reported"

# 3. Generate lab-ready audit dossier
python3 scripts/measure_machine.py report \
  --out ./measure-out \
  --org "car-use" \
  --dream "Multi-OEM real vehicle telemetry + fault episodes captured with dedicated Pi OBD-II+CAN hardware and Ed25519 provenance."

# 4. Review privacy guard before sending externally (delete .state/ before sharing)
python3 scripts/measure_machine.py review --out ./measure-out
```

## What never leaves your machine

- Full 17-character VINs (only 3-char WMI manufacturer group, model year, and salted asset hash)
- Raw GPS latitude / longitude coordinates
- File or folder paths
- Driver, mechanic, or owner names and email addresses
- Raw CAN payloads, log lines, or video frames

## Run tests

```bash
python3 -m unittest discover -s tests -v
```
