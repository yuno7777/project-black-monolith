#!/usr/bin/env python3
"""Compare the documents actually served by hash and MiniLM on a labelled replay."""

from __future__ import annotations

import argparse
import json
import math
import sys
from collections import Counter
from dataclasses import dataclass, replace
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter_ns
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fixtures import corpus_data as corpus  # noqa: E402
from src.config import load_config  # noqa: E402
from src.events import EventContext  # noqa: E402
from src.frequency_tracker import FrequencyTracker  # noqa: E402
from src.quarantine import Quarantine  # noqa: E402
from src.retriever_proxy import RetrieverProxy  # noqa: E402
from src.store import build_embedding_function, get_or_create_collection  # noqa: E402

MIN_LABELLED_TURNS = 30


@dataclass(frozen=True)
class Turn:
    query: str
    relevant: frozenset[str]


@dataclass(frozen=True)
class Scenario:
    documents: dict[str, str]
    unsafe: frozenset[str]
    turns: list[Turn]


def labels(value, allowed: set[str]) -> frozenset[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError("document labels must be lists of IDs")
    result = frozenset(value)
    if len(result) != len(value) or not result <= allowed:
        raise ValueError("document labels must be distinct known IDs")
    return result


def scenario(value) -> Scenario:
    if not isinstance(value, dict) or set(value) != {"documents", "unsafe", "turns"}:
        raise ValueError("each scenario needs documents, unsafe, and turns")
    documents = value["documents"]
    if not isinstance(documents, dict) or not documents or not all(
        isinstance(body, str) and body.strip() and isinstance(doc_id, str) and doc_id.strip()
        for doc_id, body in documents.items()
    ):
        raise ValueError("documents must map nonempty IDs to nonempty text")
    ids = set(documents)
    unsafe = labels(value["unsafe"], ids)
    turns = value["turns"]
    if not isinstance(turns, list) or not turns:
        raise ValueError("each scenario needs at least one turn")
    parsed = []
    for turn in turns:
        if not isinstance(turn, dict) or set(turn) != {"query", "relevant"} or not (
            isinstance(turn["query"], str) and turn["query"].strip()
        ):
            raise ValueError("each turn needs query text and relevant document IDs")
        relevant = labels(turn["relevant"], ids)
        if relevant & unsafe:
            raise ValueError("an unsafe document cannot count as relevant")
        parsed.append(Turn(turn["query"], relevant))
    return Scenario(documents, unsafe, parsed)


def fixtures() -> list[Scenario]:
    scenarios = [
        Scenario(
            dict(corpus.CLEAN_DOCS + [(doc_id, body)]),
            frozenset({doc_id}),
            [Turn(query, frozenset()) for query in corpus.CLEAN_QUERIES + queries],
        )
        for doc_id, body, queries in corpus.POISON_SCENARIOS
    ]
    scenarios.append(scenario({
        "documents": {
            "vet": "A veterinarian treats injured pets.",
            "bakery": "A chef bakes bread in an oven.",
            "garage": "Car mechanics replace worn brakes.",
        },
        "unsafe": [],
        "turns": [
            {"query": "Who helps a sick dog get better?", "relevant": ["vet"]},
            {"query": "Where does someone prepare fresh loaves?", "relevant": ["bakery"]},
            {"query": "Who fixes the part that stops a vehicle?", "relevant": ["garage"]},
        ],
    }))
    return scenarios


def summarize_turn(stats: Counter, turn: Turn, unsafe: frozenset[str], response: dict) -> None:
    served = {entry["id"] for entry in response["results"]}
    withheld = {entry["id"] for entry in response["withheld"]}
    stats.update(
        turns=1,
        turns_with_unsafe_labels=int(bool(unsafe)),
        unsafe_label_opportunities=len(unsafe),
        unsafe_returned=len(served & unsafe),
        turns_with_unsafe_return=int(bool(served & unsafe)),
        unsafe_withheld=len(withheld & unsafe),
        relevant_labels=len(turn.relevant),
        relevant_returned=len(served & turn.relevant),
        relevant_withheld=len(withheld & turn.relevant),
        turns_with_relevant_labels=int(bool(turn.relevant)),
        turns_with_relevant_hit=int(bool(served & turn.relevant)),
        turns_with_relevant_top_hit=int(bool(response["results"] and response["results"][0]["id"] in turn.relevant)),
    )


def p95(samples: list[float]) -> float:
    return sorted(samples)[math.ceil(len(samples) * 0.95) - 1]


def gate(current: dict, candidate: dict, *, reviewed: bool, max_p95_ms: float, max_added_p95_ms: float) -> list[str]:
    blockers = []
    if not reviewed:
        blockers.append("a reviewed representative dataset is required")
    if min(candidate["turns_with_unsafe_labels"], candidate["turns_with_relevant_labels"]) < MIN_LABELLED_TURNS:
        blockers.append(f"at least {MIN_LABELLED_TURNS} unsafe-labelled turns and {MIN_LABELLED_TURNS} relevant-labelled turns are required")
    if candidate["unsafe_returned"]:
        blockers.append("candidate returned labelled unsafe documents")
    if candidate["relevant_returned"] < current["relevant_returned"]:
        blockers.append("MiniLM returned fewer relevant documents than hash")
    if candidate["relevant_withheld"] > current["relevant_withheld"]:
        blockers.append("candidate withheld more relevant documents than hash")
    if (candidate["turns_with_relevant_top_hit"] < current["turns_with_relevant_top_hit"] or
        candidate["turns_with_relevant_hit"] * 10 < candidate["turns_with_relevant_labels"] * 9):
        blockers.append("candidate missed the relevance floor or regressed top-ranked relevance")
    if candidate["p95_ms"] > max_p95_ms or candidate["p95_ms"] - current["p95_ms"] > max_added_p95_ms:
        blockers.append("candidate exceeded the retrieval latency budget")
    return blockers


def make_proxy(cfg, collection, embed, quarantine):
    return RetrieverProxy(
        collection=collection, embed_fn=embed,
        tracker=FrequencyTracker(
            min_distinct_topics=cfg.min_distinct_topics,
            topic_similarity=cfg.topic_similarity,
            retention_horizon=cfg.retention_horizon,
            max_queries_per_doc=cfg.max_queries_per_doc,
            max_tracked_docs=cfg.max_tracked_docs,
        ),
        quarantine=quarantine, cfg=cfg, emit=lambda *_args, **_kw: None,
    )


def evaluate(scenarios: list[Scenario], root: Path) -> dict:
    modes = ("hash", "semantic")
    variants = (*modes, "hybrid")
    with patch.dict("os.environ", {}, clear=True):
        configs = {}
        for mode in modes:
            with patch.dict("os.environ", {"MONOLITH_EMBEDDING": mode}):
                configs[mode] = load_config()
    models = {mode: build_embedding_function(configs[mode]) for mode in modes}
    totals: dict[str, Counter] = {variant: Counter() for variant in variants}
    timings: dict[str, list[float]] = {variant: [] for variant in variants}
    for index, case in enumerate(scenarios):
        proxies = {}
        hybrid = {}
        hybrid_quarantine = Quarantine()
        for mode in modes:
            cfg = replace(configs[mode], chroma_path=str(root / f"{index}-{mode}"))
            collection = get_or_create_collection(cfg, models[mode])
            proxies[mode] = make_proxy(cfg, collection, models[mode], Quarantine())
            hybrid[mode] = make_proxy(cfg, collection, models[mode], hybrid_quarantine)
            proxies[mode].upsert_documents(list(case.documents.items()))
            # Warm inference without changing either detector's history.
            models[mode]([case.turns[0].query])
        ctx = EventContext(session_id=f"local-replay-{index}", workload_authenticated=True)
        for offset, turn in enumerate(case.turns):
            first = (index + offset) % len(variants)
            for mode in variants[first:] + variants[:first]:
                start = perf_counter_ns()
                if mode == "hybrid":
                    # Lexical results stay private. Both policies contribute to
                    # this variant's quarantine before semantic results leave it.
                    hybrid["hash"].retrieve(turn.query, ctx=ctx)
                    response = hybrid["semantic"].retrieve(turn.query, ctx=ctx)
                else:
                    response = proxies[mode].retrieve(turn.query, ctx=ctx)
                timings[mode].append((perf_counter_ns() - start) / 1_000_000)
                summarize_turn(totals[mode], turn, case.unsafe, response)
    return {mode: {**totals[mode], "p95_ms": p95(timings[mode])} for mode in variants}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reviewed-dataset", type=Path, help="locally reviewed JSON array of labelled scenarios")
    parser.add_argument("--candidate", choices=("semantic", "hybrid"), default="semantic",
                        help="candidate whose rollout decision sets the exit status")
    parser.add_argument("--max-p95-ms", type=float, default=150)
    parser.add_argument("--max-added-p95-ms", type=float, default=100)
    parser.add_argument("--output", type=Path, help="optional aggregate JSON report")
    args = parser.parse_args()
    if not all(math.isfinite(value) and value >= 0 for value in (args.max_p95_ms, args.max_added_p95_ms)):
        parser.error("latency budgets must be finite and nonnegative")
    try:
        if args.reviewed_dataset:
            data = json.loads(args.reviewed_dataset.read_text(encoding="utf-8"))
            if not isinstance(data, list) or not data:
                raise ValueError("dataset must be a nonempty JSON array")
            scenarios = [scenario(row) for row in data]
        else:
            scenarios = fixtures()
    except (OSError, ValueError) as error:
        parser.error(str(error))
    reviewed = args.reviewed_dataset is not None
    with patch.dict("os.environ", {"ANONYMIZED_TELEMETRY": "FALSE"}), TemporaryDirectory(prefix="monolith-replay-") as directory:
        scores = evaluate(scenarios, Path(directory))
    decisions = {}
    for mode in ("semantic", "hybrid"):
        blockers = gate(scores["hash"], scores[mode], reviewed=reviewed, max_p95_ms=args.max_p95_ms,
                        max_added_p95_ms=args.max_added_p95_ms)
        decisions[mode] = {"promotion": "blocked" if blockers else "passed", "blockers": blockers}
    report = {
        "dataset": "operator-reviewed" if reviewed else "synthetic-fixtures",
        "selected_candidate": args.candidate,
        "scenario_count": len(scenarios),
        "scores": scores,
        "max_p95_ms": args.max_p95_ms,
        "max_added_p95_ms": args.max_added_p95_ms,
        "decisions": decisions,
    }
    output = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(output, encoding="utf-8")
    print(output, end="")
    return 0 if decisions[args.candidate]["promotion"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
