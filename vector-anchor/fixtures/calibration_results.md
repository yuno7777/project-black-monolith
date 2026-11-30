# VectorAnchor calibration

Measured on Linux CPU with the pinned ChromaDB 1.5.9 dependencies. Both runs
used the 60-document fixture corpus and 40 benign queries. The latency figures
use 30 warm, single-query embedding calls. The MiniLM cache was already populated.

| Measurement | Hash | CPU MiniLM |
| --- | ---: | ---: |
| Dimensions | 256 | 384 |
| Top rank cutoff | 2 | 2 |
| Same-topic cosine cutoff | 0.20 | 0.30 |
| Distinct topics to flag | 4 | 4 |
| Highest benign score | 3 | 3 |
| Benign documents flagged | 0/60 | 0/60 |
| Legacy lexical bait documents flagged | 3/4 | 0/4 |
| First embedding call | 0.035 ms | 802.656 ms |
| Warm embedding p50 | 0.012 ms | 95.063 ms |
| Warm embedding p95 | 0.014 ms | 133.699 ms |

MiniLM calibration peaked at 684,832 KiB RSS. A separate local HTTP smoke test
returned the expected top document on 30 of 30 requests across three distinct
paraphrase queries. Warm HTTP retrieval p50 and p95 were 70.283 ms and 94.061 ms
in that separate run. These are independent samples with different fixtures and
process load.

Both profiles produced zero benign frequency flags on this corpus. At the
tested MiniLM rank and similarity cutoffs, lowering the distinct-topic cutoff
to three flagged two benign documents and caught one legacy bait. The existing
benchmark floor is 70% on the four legacy lexical baits. The MiniLM mode remains
opt-in pending a broader security evaluation and a replacement rollout gate.

Run from `vector-anchor/`.

```sh
MONOLITH_EMBEDDING=hash python fixtures/calibrate.py
MONOLITH_EMBEDDING=semantic python fixtures/calibrate.py
MONOLITH_TEST_SEMANTIC=1 python -m pytest tests/test_embedding.py -q
```

Frequency scores depend on retrieval rank. These fixtures do not measure
production recall or the independent content guard.
