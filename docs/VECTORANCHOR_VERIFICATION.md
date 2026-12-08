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

## Paired retrieval and rollout gate

The replay ran the same 39 turns through the actual VectorAnchor retrieval
path on local ChromaDB. Five synthetic scenarios used the existing four
lexical bait fixtures plus three benign paraphrase queries. Each variant had
its own detector state. The hybrid first ran lexical detection, discarded its
results, and applied its quarantine before returning MiniLM results. This
variant runs in the evaluation only.

| Variant | Turns returning an unsafe document (out of 36 labelled turns) | Unsafe candidates withheld | Relevant top result (out of 3 labelled turns) | Proxy p95 |
| --- | ---: | ---: | ---: | ---: |
| Hash | 11 | 4 | 1 | 8.340 ms |
| MiniLM | 7 | 0 | 3 | 62.441 ms |
| MiniLM with lexical detection | 6 | 3 | 3 | 58.956 ms |

All three returned three relevant documents and withheld zero relevant
documents on the labelled turns. Latency includes embedding, Chroma retrieval,
and filtering. It excludes HTTP, outbox delivery, and persistent state writes.
The hybrid and MiniLM timings are individual observations from 39 turns.

```sh
python vector-anchor/fixtures/replay_retrieval.py --output /tmp/monolith-replay.json
python vector-anchor/fixtures/replay_retrieval.py --candidate hybrid \
  --reviewed-dataset /path/to/reviewed.json --output /tmp/monolith-reviewed.json
```

The JSON input is an array of scenarios. Each scenario has a `documents`
object mapping IDs to text, an `unsafe` array of IDs, and a `turns` array.
Each turn has a `query` string and a `relevant` array of known safe IDs.
Use a redacted, locally reviewed split that reflects the intended workload.
Supplying it attests that a reviewer has checked the labels and relevance.
The report contains aggregate counts only and the replay never serves a live
request.

Promotion requires at least 30 unsafe-labelled and 30 relevance-labelled
turns, zero unsafe returns, at least a 90% relevance hit rate, and no
regression from hash in relevant returns, top-ranked hits, or relevant
documents withheld. The provisional p95 budgets are 150 ms total and 100 ms
above hash. Set the deployment budgets through `--max-p95-ms` and
`--max-added-p95-ms`. The command exits 1 when the selected candidate fails
and prints outcomes for both variants. The synthetic run exited 1 for both
because each returned unsafe documents and the fixture lacked representative
labels. The deployment default stays on hash.

### Compare backends through the HTTP service

On Linux with the locked VectorAnchor dependencies and the checksum-verified
MiniLM model cached, run the comparison against an extracted source release.
It starts each backend in a separate loopback process, loads matching source
grants, and submits the same labelled queries through authenticated HTTP.

```sh
python vector-anchor/fixtures/compare_retrieval_http.py \
  --release /path/to/extracted-release --output /tmp/retrieval-comparison.json
```

The bundled workload uses public documentation and synthetic private
placeholders. For candidate evaluation, pass `--spec` with a representative
dataset in the same format and `--dataset-review` with a JSON object
containing the reviewer's identity in `reviewer` and the SHA-256 digest of
that exact dataset in `dataset_sha256`. The record is an operator
attestation. The report includes resource measurements, source-scope
controls, and case IDs. It omits query and document text.

The comparison checks 90% top-three relevance, no regression on first or
top-three results, zero restricted references, and successful scope and
authorization controls. Defaults are 150 ms HTTP p95 and 1,024 MiB peak RSS.
Exit status 1 means the candidate is blocked, including runs without a
dataset review. Passing the HTTP comparison provides evidence for a rollout
review. The separate safety replay still applies before changing the backend.
