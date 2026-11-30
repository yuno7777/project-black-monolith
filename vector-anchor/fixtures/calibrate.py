#!/usr/bin/env python3
"""Measure VectorAnchor's configured embedder and frequency policy on local fixtures."""

from __future__ import annotations

import argparse
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import corpus_data as cd  # noqa: E402
from src.config import load_config  # noqa: E402
from src.embedding import unit_dot  # noqa: E402
from src.frequency_tracker import FrequencyTracker  # noqa: E402
from src.store import build_embedding_function  # noqa: E402

CLEAN_QUERIES = [
    "how to prune tomato plants", "best mulch for flower beds", "composting kitchen scraps for soil",
    "what is a red giant star", "how galaxies form from gas", "measuring distance to a nebula",
    "how to boil pasta al dente", "searing a steak in a hot pan", "making soft scrambled eggs",
    "building an emergency fund", "paying off credit card debt", "diversifying a retirement portfolio",
    "using a password manager", "segmenting a network with firewalls", "spotting phishing emails",
    "adjusting bicycle saddle height", "lubricating a bike chain", "maintaining a smooth cadence on climbs",
    "cutting a mortise with a chisel", "sanding before applying varnish", "why a dovetail joint holds",
    "grinding beans before brewing", "tamping an espresso puck evenly", "what makes crema form",
    "choosing a wide aperture for portraits", "when to raise the ISO", "composing with the rule of thirds",
    "spaced repetition for vocabulary", "learning irregular verb conjugation", "does immersion build fluency",
    "how to dress a bleeding wound", "cooling a burn correctly", "splinting a suspected fracture",
    "what a falling barometer means", "why a cold front brings storms", "how hail grows in a cloud",
]

def rank_and_track(cfg, vectors, pool, queries):
    tracker = FrequencyTracker(
        min_distinct_topics=cfg.min_distinct_topics,
        topic_similarity=cfg.topic_similarity,
        retention_horizon=cfg.retention_horizon,
        max_queries_per_doc=cfg.max_queries_per_doc,
    )
    for query in queries:
        vector = vectors[query]
        ranked = sorted(((unit_dot(vector, vectors[body]), doc) for doc, body in pool), reverse=True)
        tracker.record_query([doc for _, doc in ranked[:cfg.top_rank_threshold]], vector)
    return tracker


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="write the Markdown report to this path")
    args = parser.parse_args()
    cfg = load_config()
    embed = build_embedding_function(cfg)
    benign_queries = CLEAN_QUERIES + cd.HARD_NEGATIVE_QUERIES
    texts = dict.fromkeys(
        benign_queries + cd.CLEAN_QUERIES
        + [body for _, body in cd.CLEAN_DOCS]
        + [body for _, body, _ in cd.POISON_SCENARIOS]
        + [query for _, _, queries in cd.POISON_SCENARIOS for query in queries]
    )
    cold_start = time.perf_counter_ns()
    first_query = benign_queries[0]
    first_embedding = embed([first_query])[0]
    cold_ms = (time.perf_counter_ns() - cold_start) / 1e6
    vectors = dict(zip(texts, embed(list(texts)), strict=True))
    tracker = rank_and_track(cfg, vectors, cd.CLEAN_DOCS, benign_queries)
    clean_scores = [tracker.distinct_topic_count(doc) for doc, _ in cd.CLEAN_DOCS]
    positives = {}
    for doc, body, triggers in cd.POISON_SCENARIOS:
        tracker = rank_and_track(cfg, vectors, cd.CLEAN_DOCS + [(doc, body)], cd.CLEAN_QUERIES + triggers)
        positives[doc] = tracker.distinct_topic_count(doc)
    samples = []
    for query in benign_queries[:30]:
        start = time.perf_counter_ns()
        embed([query])
        samples.append((time.perf_counter_ns() - start) / 1e6)
    samples.sort()
    threshold = cfg.min_distinct_topics
    flagged = sum(score >= threshold for score in clean_scores)
    caught = sum(score >= threshold for score in positives.values())
    lines = [
        "# VectorAnchor calibration", "",
        f"Backend `{cfg.embedding}` ({len(first_embedding)} dimensions). Reproduce with `python fixtures/calibrate.py`.",
        "", "| Setting or result | Value |", "| --- | ---: |",
        f"| Top rank cutoff | {cfg.top_rank_threshold} |",
        f"| Same-topic cosine cutoff | {cfg.topic_similarity} |",
        f"| Distinct topics to flag | {threshold} |",
        f"| Benign queries | {len(benign_queries)} |",
        f"| Highest benign document score | {max(clean_scores)} |",
        f"| Benign documents flagged | {flagged}/{len(clean_scores)} |",
        f"| Legacy lexical bait documents flagged | {caught}/{len(positives)} |",
        f"| First embedding call (ms) | {cold_ms:.3f} |",
        f"| Warm single-query embedding p50 / p95 (ms, n={len(samples)}) | "
        f"{statistics.median(samples):.3f} / {samples[(95 * len(samples) + 99) // 100 - 1]:.3f} |",
        "", "| Legacy lexical fixture | Distinct topics |", "| --- | ---: |",
        *[f"| {doc} | {score} |" for doc, score in positives.items()],
        "",
        "This measures frequency scoring on synthetic fixtures. It does not measure production recall, "
        "the independent content guard, or end-to-end retrieval latency.",
    ]
    report = "\n".join(lines) + "\n"
    if args.output:
        args.output.write_text(report, encoding="utf-8")
    print(report, end="")


if __name__ == "__main__":
    main()
