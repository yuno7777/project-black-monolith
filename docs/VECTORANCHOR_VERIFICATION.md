# VectorAnchor verification

The Linux baseline used main at `f93de27`. The verification run used the code
at `f7a8825` on CPU with PostgreSQL 17. The native demo verified all three
defense layers in the ledger both before and after the edits.

## Test results

| Suite | Baseline passed | Updated passed | Other results |
| --- | ---: | ---: | --- |
| Python shared delivery | 57 | 57 | |
| VectorAnchor | 165 | 168 | Includes the real MiniLM and Chroma test |
| TraceAudit | 261 | 263 | One expected failure in both runs |
| MCP-Shield | 156 | 157 | Two ignored benchmark tests in both runs |
| PBM Secret Boundary | 79 | 79 | |
| Dashboard | 173 | 173 | One skipped database test in both runs |
| Native script tests | 76 | 76 | |
| Evaluation harness tests | 5 | 5 | |
| **Total** | **972** | **978** | **Zero unexpected failures in the listed suites** |

Changes in the regressions cover an unauditable tool result inside a multi-turn
request, quarantine persistence across follow-up turns, redaction of an
existing encoded public canary, rejection of a broader advertised tool schema,
and continued refusal when a revoked session changes tool-call arguments.

The canonical contract checks passed. The checker also validated 58 captured
event envelopes and 100 normalized PostgreSQL ledger entries as separate
batches. The two batches can overlap. The event-envelope schema was unchanged.

## Integration commands

`./monolith init` succeeded. `docker compose up -d --build --wait` failed
while extracting the Supabase image because the filesystem ran out of space.
The native application used a disposable PostgreSQL 17 container and a local
database connection. It passed the fixture and protected-agent ledger checks.

```sh
python3 scripts/run_local_demo.py --no-hold --dash-port 3030 --va-port 8031 --ta-port 8032
python3 scripts/run_local_demo.py --no-hold --skip-build --dash-port 3030 --va-port 8031 --ta-port 8032
python3 contracts/check_contracts.py --events <captured-envelopes.json> --events <ledger-envelopes.json>
MONOLITH_DASHBOARD_BASE=http://127.0.0.1:3030 bash scripts/run_all_verifications.sh
```

The final Compose wrapper exited 1. It reached the native dashboard for HTTP
checks, and its Compose-dependent steps had no running stack. The reported
counts below describe that partial run.

| Script | Passed assertions | Failed assertions |
| --- | ---: | ---: |
| Ingest | 15 | 1 |
| Recovery | Early exit | Missing Compose services |
| Incidents | 30 | 3 |
| Correlation | 7 | 8 |
| Circuit breaker | 4 | 8 |
| Benchmarks | 10 | 2 |

## Benchmarks

```sh
MONOLITH_EMBEDDING=semantic MONOLITH_DASHBOARD_BASE=http://127.0.0.1:3030 bash scripts/run_benchmarks.sh
MONOLITH_EMBEDDING=hash MONOLITH_DASHBOARD_BASE=http://127.0.0.1:3030 bash scripts/run_benchmarks.sh
```

The hash run uploaded all five detector reports with HTTP 201. The semantic
run scored all three modules and exited 1 at the existing frequency-accuracy
gate. Its results stayed local.

| Detector and measured run | TP | FP | TN | FN | p50 / p95 overhead |
| --- | ---: | ---: | ---: | ---: | ---: |
| VectorAnchor frequency, hash | 3 | 0 | 60 | 1 | 228.6 / 351.9 µs |
| VectorAnchor frequency, MiniLM | 0 | 0 | 60 | 4 | 350.5 / 496.0 µs |
| TraceAudit divergence, hash run | 4 | 0 | 36 | 0 | 55.1 / 69.0 µs |
| TraceAudit PII, hash run | 6 | 0 | 9 | 0 | Unmeasured |
| MCP-Shield description sanitizer | 5 | 0 | 7 | 2 | 1.983 / 2.023 µs |
| MCP-Shield schema fingerprint | 4 | 0 | 4 | 0 | Unmeasured |

The VectorAnchor overhead excludes inference and search. The separate MiniLM
calibration measured 95.063 / 133.699 ms p50 / p95 for warm embeddings with a
peak RSS of 684,832 KiB. The local HTTP smoke returned 30 of 30 expected top
hits across three distinct paraphrase queries and measured 70.283 / 94.061 ms
p50 / p95 in a separate run. Those runs used different fixtures and process
loads. See [calibration results](../vector-anchor/fixtures/calibration_results.md).

The semantic mode is opt-in until it has a representative security evaluation
and a passing rollout gate. Fixture results cover the listed cases. Full
Compose recovery and general multi-turn injection coverage remain unverified.
