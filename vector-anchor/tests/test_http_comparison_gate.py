from fixtures.compare_retrieval_http import rollout_blockers


def test_comparison_requires_review_and_verified_scope_under_resource_budgets():
    score = {
        "relevance_cases": 35,
        "relevant_top_1": 27,
        "relevant_top_3": 33,
        "unassigned_controls": 2,
        "unassigned_empty_result_controls": 2,
        "restricted_document_references_served": 0,
        "restricted_document_references_in_withheld_output": 0,
        "positive_control_private_document_visible_to_authorized_reader": True,
        "authorization_controls": {"revoked": True, "foreign_tenant": True, "missing_token": True},
        "latency_relevance_requests": {"p95_ms_nearest_rank": 123},
        "process_peak_rss_kib": 300_000,
    }
    review = {"reviewer": "fixture-reviewer", "dataset_sha256": "a" * 64}
    assert rollout_blockers(score, score, review, 150, 1024) == []
    assert len(rollout_blockers(score, score, None, 150, 1024)) == 1
    changed = {**score, "relevant_top_3": 31, "restricted_document_references_in_withheld_output": 1}
    blockers = rollout_blockers(score, changed, review, 100, 200)
    assert len(blockers) == 4
    failed_baseline = {**score, "authorization_controls": {"revoked": False}}
    assert len(rollout_blockers(failed_baseline, score, review, 150, 1024)) == 1
