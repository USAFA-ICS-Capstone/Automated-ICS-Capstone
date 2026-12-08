# Sample assessment report

`report.md` and `report.json` are the unmodified **deterministic report** (no AI) of a
real live run against the GRFICSv3 lab:

```bash
deploy/agent/run.sh assess --model vm-qwen35-122b --range-baseline clean-v2
```

- Run: `run-20261208-163956-a73c` (prompt v16, harness h6, Qwen3.5-122B-A10B on vLLM)
- Target: GRFICSv3 at baseline `clean-v2` (8 containers, 15 images, 7 networks)
- 20 configuration rules; no image vulnerability scanning (Trivy was removed on 2026-12-08)

The agent's own report for the same run is in `outputs/run-20261208-163956-a73c/agent_report.md`.
