# Local lab budget

Development machine: MacBook Pro, Apple M3 Max, 64 GB unified memory.

## Where things run

- **Containers** run in Docker Desktop's Linux VM. Docker on macOS cannot use the Apple GPU.
- **The local model runs on the host**, not in Docker: Ollama serving Qwen2.5-7B-Instruct with Metal acceleration. Containers reach it at `host.docker.internal:11434` through the LLM gateway. vLLM stays the EKS serving target (ADR 0008).

## Memory budget (planned; measured figures replace these at the end of each milestone)

| Component | Milestone | Planned memory |
|---|---|---|
| Keycloak | M1 | 1.0 GB |
| Postgres (checkpoints, outbox, records) | M1 | 1.0 GB |
| OPA | M1 | 0.1 GB |
| Orchestrator (2 replicas) | M1 | 0.6 GB |
| LLM gateway | M1 | 0.3 GB |
| MCP servers (2 in M1, up to 7 by M4) | M1–M4 | 0.15 GB each, ~1.1 GB total |
| Approval service and audit checkpoint store | M1 | 0.4 GB |
| Object store (MinIO) | M2 | 0.3 GB |
| Edge proxy and deception layer (incl. decoy LLM endpoint) | M3 | 0.4 GB |
| HAPI FHIR | M4 | 2.0 GB |
| Prometheus, Grafana, Tempo | M1 / M5 | 1.5 GB |
| **Docker subtotal (all milestones)** | | **~8.7 GB** |
| Ollama + Qwen2.5-7B-Instruct (Q4_K_M) on the host | M1 | ~6 GB |
| **Total** | | **~15 GB** |

Recommended Docker Desktop allocation: **16 GB memory, 8 CPUs**. That leaves ample headroom on a 64 GB machine. A larger local model (e.g. a 14B variant) also fits if the evaluation shows the 7B model is the bottleneck, but EKS parity favours the 7B.

## Checks at the end of each milestone

`docker stats --no-stream` and the Ollama process's resident memory are recorded in that milestone's evidence file, and this table is updated with measured values.
