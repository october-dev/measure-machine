# Agents

Read [SKILL.md](SKILL.md) first.

Hard rules:
- Read-only. Never modify, move, rename, or upload user telemetry, video, or log files.
- Never print raw VINs, GPS coordinates, file paths, or person names in reports or summaries.
- Never mix simulated (`--sim`) runs into real-machine asset counts.
- Always run `--mode full` unless the user explicitly asks for a quick sampled look (`--mode simple`).
- Always run `review` and remind the user to delete `<out>/.state/` before sharing `measure.json`, `report.md`, and `machine_dataset_summary.csv`.
