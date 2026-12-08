# Agent Security Assessment — `net-20261122-180451-196b`

**Agent status:** error · **Overall risk (agent):** n/a · **Generated:** 2026-11-22 18:13 UTC

**Model:** `local-vllm` (vllm / `Qwen/Qwen3-32B`) · **Prompt:** nx12 · **Snapshot:** ``

> What the agent found by itself with read-only MCP tools. It did not see the deterministic findings. The findings are the agent's own claims and were not checked against the collected data: review them by hand.

## 1. Summary

The agent produced no valid assessment (status: error). See errors below.

Findings: 0 ()


## 2. Findings

_None._


## 3. Limitations (stated by the agent)

_None._


**Errors / notes during the run:**

- agent: APIConnectionError: Connection error.


## 4. Execution metrics

| Metric | Value |
|---|---|
| Duration (total / collect / scan / agent) | 544.42s / 0.0s / 0.0s / 0.0s |
| Tool calls (total / by agent / blocked) | 4 / 4 / 0 |
| Model requests | 4 |
| Tokens (in / out / total) | 30448 / 5644 / 36092 |


**MCP servers:**

| Server | Role | Version | Connected | Approved tools |
|---|---|---|---|---|
| nmap | network_scanner | - | yes | check_single_port, quick_scan, service_scan, nmap_scan |
| modbus | ics_protocol | - | yes | read_registers, read_coils |


**Tool calls by name:** `harness.update_plan`×1, `nmap.nmap_scan`×2, `nmap.service_scan`×1
