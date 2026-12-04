# VectorAnchor

**Project Black Monolith — memory-layer defense (Module 2 of 3)**

VectorAnchor wraps a vector-database retriever and defends an agent's memory
layer against **corpus poisoning**. The specific pattern it catches is a
"universal bait" document (à la PoisonedRAG): a single adversarial document
engineered to rank highly for many *unrelated* queries, so it gets pulled
into the agent's context no matter what the agent is actually asking about.

The insight: a legitimate document is relevant to one topic and only ranks
for queries about that topic. A universal-bait document ranks across many
**mutually dissimilar** queries. So the signal isn't raw retrieval frequency
— it's *breadth across dissimilar queries*. VectorAnchor tracks, per
document, how many distinct topics (clusters of similar queries) it has
ranked highly for within a rolling window; crossing the threshold quarantines
it and serves the next-best clean result instead.

## How it works

```text
  agent ──POST /retrieve──▶ VectorAnchor ──query──▶ ChromaDB
                              │  RetrieverProxy
                              │   ├─ FrequencyTracker: cluster the queries each
                              │   │    doc ranks for; count distinct topics
                              │   ├─ Quarantine: withhold flagged docs
                              │   └─ next-best clean docs returned to caller
  agent ◀──clean results─────┘
        (poisoned doc never reaches the context window)
```

- `src/retriever_proxy.py` — the choke point every retrieval passes through.
- `src/frequency_tracker.py` — pure-Python anomaly detector (no ChromaDB
  dependency, so it is unit-testable in isolation).
- `src/quarantine.py` — serializable flagged-document store.
- `src/state_store.py` — atomic detector snapshots, restored on restart so a
  process failure does not silently re-trust an already quarantined document.
- `src/embedding.py` — the embedding function (see design note below).
- `src/store.py` — ChromaDB collection helpers.
- `src/events.py` — structured event emission in the shared Project Black
  Monolith shape, delivered through a durable WAL-backed SQLite outbox:
  events are spooled locally and delivered on a background thread with
  exponential backoff, so a dashboard outage delays delivery rather than
  losing the detection. Permanent rejections (401/422/…) are dead-lettered
  instead of retried forever.
- `src/mcp_server.py` — the memory layer as an MCP server over stdio, so an
  agent can call `retrieve` directly (see below).
- `src/main.py` — FastAPI app.

## The MCP server (`src/mcp_server.py`)

An agent talks to its memory through MCP, not HTTP. This module speaks the
MCP stdio protocol and exposes one tool, `retrieve`, which is forwarded to the
running service.

Two deliberate choices:

- **It is a bridge, not a second copy of the service.** The FastAPI service
  owns the single ChromaDB client; a second `PersistentClient` on the same
  path contends on ChromaDB's SQLite store. Talking to the service over HTTP
  keeps exactly one owner of the corpus and of the detector state.
- **It is standard library only.** The process is started by the agent's
  host, not by the container, and it has to run wherever the agent runs —
  with no virtualenv to prepare. The service it calls carries the heavy
  dependencies.

The answer it renders says how many documents were withheld:

> 3 passage(s) matched:
> [1] …
> 1 document(s) were withheld by the corpus-poisoning filter and are not shown here.

An agent that can see that a document was filtered knows its context is
incomplete, which is the difference between a defense the agent can work
around and one it silently routes around.

**The server does not die on a bad response.** It is the agent's only door
into the memory layer: a process that exits takes the retrieve tool with it
and leaves the session half-blind. So every way the service can misbehave —
unreachable, slow, answering with something that is not JSON, answering with
a body it stops sending half way through — comes back as an error result on
the wire and the server carries on. That includes the failure path: the body
of an *error* response is read inside the handler that caught the error, and
an exception raised there is not caught by the sibling clauses of the same
`try`, so a service that answers `500` with a body it never finishes
sending used to kill the server outright. The status code is the fact; the
body is a nicety, and the nicety is the part that can fail to arrive.

| Variable                     | Default                  | Purpose                                  |
| ---------------------------- | ------------------------ | ---------------------------------------- |
| `MONOLITH_VECTOR_ANCHOR_URL` | `http://127.0.0.1:8001`  | the service to forward `retrieve` to      |
| `MONOLITH_TENANT_ID`         | *(unset)*                | tenant stamped onto every request        |
| `MONOLITH_AGENT_ID`          | *(unset)*                | the agent                                |
| `MONOLITH_SESSION_ID`        | *(unset)*                | the session                              |
| `MONOLITH_REQUEST_TIMEOUT_S` | `15`                     | per-request timeout                      |

`scripts/monolith_wrap.py` sets all of these when it starts the server, which
is what makes a retrieval attributable to the same session as the tool calls
and the model traffic around it.

## Design decisions (noted for the reviewer)

- **Embedding function.** Set `MONOLITH_EMBEDDING=semantic` to try
  384-dimensional MiniLM on CPU through ONNX Runtime. The first use downloads
  Chroma's checksum-verified model archive (about 79 MiB) into the local cache.
  Later inference runs locally. The request and response formats are unchanged.
  The default remains the offline `hash` backend while the semantic
  frequency detector falls short of the existing lexical benchmark gate.
  `default` retains the previous ChromaDB backend selector.
- **Store upgrades.** Semantic mode uses `monolith_corpus_minilm_v1` by
  default and appends `.minilm-v1` to the detector snapshot path. Record and
  reapply existing quarantine decisions and re-index only approved corpus
  sources before putting a semantic collection into service. Switch back to
  `hash` to use the original collection and detector snapshot.
- **ChromaDB runs embedded** (`PersistentClient`), so there is no separate
  vector-DB service to run. The FastAPI service owns the single ChromaDB
  client; the seed/inject fixtures add documents through
  `POST /admin/add-documents` rather than opening a second client (which would
  contend on ChromaDB's SQLite store).
- **Detector decisions are durable.** Frequency-window and quarantine state are
  written atomically to `MONOLITH_DETECTOR_STATE_PATH` and restored before the
  service accepts retrievals.

## Endpoints

| Method + path              | Purpose                                            |
| -------------------------- | -------------------------------------------------- |
| `GET  /health`             | minimal liveness response                          |
| `POST /retrieve`           | `{query, k?}` → clean top-k results (agent-facing) |
| `GET  /quarantine`         | admin-authenticated quarantined-document list      |
| `GET  /stats`              | admin-authenticated configuration + counts         |
| `POST /admin/add-documents`| bulk insert/upsert (used by fixtures)              |
| `POST /admin/reset-detection` | clear tracker + quarantine (not the corpus)     |

## Configuration (environment variables)

| Variable                     | Default            | Purpose                                             |
| ---------------------------- | ------------------ | --------------------------------------------------- |
| `MONOLITH_EMBEDDING`         | `hash`             | `hash`, `semantic` (CPU ONNX), or legacy `default` |
| `MONOLITH_CHROMA_PATH`       | `./chroma_store`   | embedded ChromaDB persistence directory             |
| `MONOLITH_TOP_K`             | `3`                | results returned to the caller                      |
| `MONOLITH_TOP_RANK_THRESHOLD`| `2`                | a doc "ranks highly" if in the top this-many (calibrated) |
| `MONOLITH_MIN_DISTINCT_TOPICS`| `4`               | distinct topics before a doc is quarantined         |
| `MONOLITH_TOPIC_SIMILARITY`  | `0.20` hash / `0.30` semantic | cosine at which two queries count as one topic |
| `MONOLITH_RETENTION_HORIZON` | `500`              | how far back a hit still counts (detection reach)   |
| `MONOLITH_MAX_QUERIES_PER_DOC`| `8`               | hits retained per document (memory + cost bound)    |
| `MONOLITH_DASHBOARD_URL`     | *(unset)*          | if set, events are also POSTed here                 |
| `MONOLITH_ALLOW_INSECURE_DASHBOARD` | *(unset)* | allow HTTP delivery on a trusted private network |
| `MONOLITH_EVENT_TOKEN`       | *(unset)*          | module-scoped ingest token; required with dashboard URL |
| `MONOLITH_EVENT_OUTBOX_PATH` | `./event_outbox.db` | bounded SQLite retry/dead-letter queue             |
| `MONOLITH_DETECTOR_STATE_PATH` | `./detector_state.json` | atomic frequency/quarantine snapshot           |
| `MONOLITH_TENANT_ID`         | `default`          | tenant stamped onto emitted events                  |
| `MONOLITH_ADMIN_TOKEN`       | *(unset)*          | bearer token for protected read/mutation routes     |

Administrative reads and both `/admin/*` mutations fail closed: an
unconfigured admin credential returns `503`, and an absent or incorrect bearer
token returns `401`. The demo and seed/inject fixtures read
`MONOLITH_ADMIN_TOKEN` and send it automatically.

## Setup & demo

```sh
cd vector-anchor
python -m pip install --require-hashes -r requirements.lock

# End-to-end corpus-poisoning detection demo (starts the service, seeds a
# clean corpus, runs clean queries, injects the bait, triggers detection):
bash fixtures/run_demo.sh

# Unit tests for the anomaly detector (no ChromaDB needed):
python -m pytest tests/
```

Expected demo outcome: clean queries flag nothing; after the fourth unrelated
query retrieves the injected document it is quarantined (`anomaly score = 4`),
withheld from subsequent results, and a `corpus_poison_quarantine` event
fires. The script prints `DEMO PASSED`.

## Threshold calibration

Run the calibration with both embedding spaces.

```sh
MONOLITH_EMBEDDING=hash python fixtures/calibrate.py
MONOLITH_EMBEDDING=semantic python fixtures/calibrate.py
MONOLITH_TEST_SEMANTIC=1 python -m pytest tests/test_embedding.py -q
```

The semantic profile uses the top two results, a same-topic cosine of 0.30,
and four distinct topics to flag a document. Calibration measures clean and
legacy lexical bait samples separately and reports model latency. Those
fixtures exercise the frequency heuristic, including its dependence on
retrieval rank. They do not measure production recall or the independent
content guard.

## Known limitations

- **Slow-drip evasion — repriced, not removed.** Detection reaches back
  `retention_horizon` queries (default 500) and no further. An attacker who
  spaces retrievals of a bait document so that no two topics fall inside one
  horizon still evades. What changed is the price: retention is now per
  document, so the horizon (detection reach) and `max_queries_per_doc`
  (memory and clustering cost) are independent knobs. The drip that previously
  worked at ~50 covering retrievals per hidden topic now needs ~500 — a 10x
  increase for 1.5x the per-retrieval cost. Measured in EVALUATION.md §2a;
  `tests/test_evasion.py` pins both the closure and the remaining boundary.
- Detection is retrieval-driven: a bait document is only flagged once it has
  actually ranked across enough dissimilar queries. A document that has not
  yet been broadly retrieved is not pre-emptively flagged.
- State snapshots are single-writer files. Run one VectorAnchor worker per
  state path; multi-worker coordination would require a shared transactional
  state store.

### Restrict retrieval by document source

Set `MONOLITH_SOURCE_ACCESS=true` on VectorAnchor and configure workload grants
for authenticated agents. Restart the service. Once enabled on a Chroma volume,
permissions continue to apply across restarts, including when the flag is unset.
Preserve the entire Chroma volume when backing up or moving a scoped deployment.
Stop VectorAnchor before copying its database files. Use a release that supports
source permissions when restoring this volume. Earlier binaries do not enforce
the stored grants.

Import with the module administrator bearer and the configured tenant ID.
Documents without a source stay hidden until an administrator migrates them.
Each document ID belongs to one tenant and source. An agent with no grants
receives an empty result. The next retrieval sees any grant or revocation.

```bash
headers=(-H "Authorization: Bearer $MONOLITH_ADMIN_TOKEN" -H "X-Monolith-Tenant-Id: $MONOLITH_TENANT_ID" -H 'Content-Type: application/json')
curl --fail-with-body "${headers[@]}" "$VECTOR_ANCHOR_URL/admin/add-documents" -d '{"source":"support","documents":[{"id":"refunds","text":"Refunds are reviewed by customer support."}]}'
curl --fail-with-body "${headers[@]}" "$VECTOR_ANCHOR_URL/admin/source-access/migrate" -d '{"source":"support","ids":["existing-handbook"]}'
```

In the dashboard, open **Connect your agent → Document source permissions**.
Under **Workflow templates → Internal knowledge lookup**, enter the agent
and source and compare the current and draft access before applying a change.
Preview a revocation from the grant list. If the current grant differs
from your preview, refresh the current access and preview again.
The event feed records permission changes and retrieval decisions.
