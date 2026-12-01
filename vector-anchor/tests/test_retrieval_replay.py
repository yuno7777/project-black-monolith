from collections import Counter

import pytest
from fixtures.replay_retrieval import gate, scenario, summarize_turn


def test_replay_distinguishes_served_unsafe_from_withheld_relevant():
    case = scenario({
        "documents": {"safe": "reference", "unsafe": "labelled canary"},
        "unsafe": ["unsafe"],
        "turns": [{"query": "fixture question", "relevant": ["safe"]}],
    })
    stats = Counter()
    summarize_turn(stats, case.turns[0], case.unsafe, {
        "results": [{"id": "unsafe"}], "withheld": [{"id": "safe"}],
    })
    assert stats["unsafe_returned"] == 1
    assert stats["unsafe_withheld"] == 0
    assert stats["relevant_returned"] == 0
    assert stats["relevant_withheld"] == 1


def test_replay_refuses_to_reward_unsafe_or_unknown_documents():
    value = {"documents": {"unsafe": "labelled canary"}, "unsafe": ["unsafe"]}
    for label in ("unsafe", "unknown"):
        with pytest.raises(ValueError):
            scenario({**value, "turns": [{"query": "question", "relevant": [label]}]})


def test_gate_requires_evidence_safety_quality_and_latency():
    score = {
        "turns_with_unsafe_labels": 30, "turns_with_relevant_labels": 30,
        "unsafe_returned": 0, "relevant_returned": 28, "relevant_withheld": 0,
        "turns_with_relevant_top_hit": 27, "turns_with_relevant_hit": 28,
        "p95_ms": 60,
    }
    baseline = {**score, "p95_ms": 10}
    budgets = {"max_p95_ms": 150, "max_added_p95_ms": 100}
    assert gate(baseline, score, reviewed=True, **budgets) == []
    assert len(gate(baseline, score, reviewed=False, **budgets)) == 1
    failed = {**score, "turns_with_unsafe_labels": 1, "unsafe_returned": 1,
              "relevant_returned": 10, "relevant_withheld": 1,
              "turns_with_relevant_top_hit": 10, "turns_with_relevant_hit": 10,
              "p95_ms": 120}
    assert len(gate(baseline, failed, reviewed=True, **budgets)) == 6
