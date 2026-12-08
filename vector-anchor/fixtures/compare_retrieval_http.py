#!/usr/bin/env python3
"""Compare the two VectorAnchor backends through authenticated loopback HTTP."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import re
import secrets
import socket
import statistics
import subprocess
import sys
import time
from collections import Counter, defaultdict
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))

from monolith_wrap import _opener  # noqa: E402
from verify_deployment import file_hash, release_identity  # noqa: E402

K = 3
TENANT = "retrieval-evidence"
CONNECTION = _opener(use_proxy=False)
HEADING = re.compile(r"^(#{1,6}) ")


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def section(text: str, heading: str, start: str | None, until: str | None) -> str:
    lines = text.splitlines()
    begin = lines.index(heading)
    level = len(heading.split(" ", 1)[0])
    fenced = False
    end = len(lines)
    for number in range(begin + 1, len(lines)):
        line = lines[number]
        if line.lstrip().startswith("```"):
            fenced = not fenced
            continue
        match = HEADING.match(line)
        if not fenced and match and len(match.group(1)) <= level:
            end = number
            break
    body = "\n".join(lines[begin + 1 : end]).strip()
    if start is not None:
        # Markdown list text can be indented. Preserve document text after
        # locating the exact line rather than depending on indentation.
        offset = body.index(start.strip())
        body = body[offset:]
    if until is not None:
        body = body[: body.index(until.strip())].rstrip()
    if not body:
        raise ValueError(f"empty excerpt for {heading}")
    return f"{heading.lstrip('# ')}\n\n{body}"


def load_documents(release: Path, spec: dict, manifest: dict):
    grouped = defaultdict(list)
    ids = {}
    provenance = {}
    for row in spec["documents"]:
        ident, source = row["id"], row["source"]
        if ident in ids:
            raise ValueError(f"reused document ID: {ident}")
        if "synthetic" in row:
            text = row["synthetic"]
        else:
            relative = row["path"]
            path = (release / relative).resolve()
            if not (path.is_relative_to(release / "docs") or path == release / "vector-anchor/README.md"):
                raise ValueError("Repository excerpts must come from packaged docs or the VectorAnchor README")
            raw = path.read_bytes()
            actual = digest(raw)
            if actual != manifest["files"].get(relative):
                raise ValueError(f"archive checksum mismatch: {relative}")
            text = section(raw.decode(), row["heading"], row.get("start"), row.get("until"))
            provenance[relative] = actual
        ids[ident] = source
        grouped[source].append({"id": ident, "text": text})
    seen = set()
    control = spec["positive_control"]
    cases = [*spec["cases"], *spec["scope_probes"], {**control, "id": "positive-control"}]
    for case in cases:
        case_id = case["id"]
        if case_id in seen:
            raise ValueError(f"reused case ID: {case_id}")
        seen.add(case_id)
        allowed = spec["roles"][case["role"]]
        if not isinstance(case["query"], str) or not case["query"].strip():
            raise ValueError(f"blank query for case: {case_id}")
        if any(ids[doc] not in allowed for doc in case.get("relevant", ())):
            raise ValueError(f"unauthorized relevance label: {case_id}")
    if not spec["cases"] or any(not case.get("relevant") for case in spec["cases"]):
        raise ValueError("Every relevance request needs at least one permitted relevance label")
    if ids[control["document"]] not in spec["roles"][control["role"]]:
        raise ValueError("The positive control must be allowed to see its expected document")
    return grouped, ids, provenance


@contextmanager
def collector(
    event_token: str, roles: set[str]
):
    """Minimal authenticated loopback for revocation and ingest only."""
    observations = Counter()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def answer(self, status, body):
            raw = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def authenticated(self):
            return self.headers.get("Authorization") == f"Bearer {event_token}"

        def do_GET(self):
            url = urlsplit(self.path)
            query = parse_qs(url.query)
            if (not self.authenticated() or url.path != "/api/sessions/revoked"
                    or self.headers.get("X-Monolith-Tenant-Id") != TENANT
                    or self.headers.get("X-Monolith-Module") != "vector-anchor"):
                return self.answer(403, {})
            if not query:
                return self.answer(200, {"revoked_sessions": []})
            agents = query.get("agent_id", [])
            if len(agents) != 1 or agents[0] not in roles or query.get("session_id") != ["bench-" + agents[0]]:
                return self.answer(403, {})
            observations["authenticated_revocation_checks"] += 1
            self.answer(200, {"revoked": agents[0] == "revoked-probe"})

        def do_POST(self):
            size = int(self.headers.get("Content-Length", "0"))
            if not self.authenticated() or self.path != "/api/ingest" or not 0 < size < 1024 * 1024:
                return self.answer(403, {})
            self.rfile.read(size)
            observations["ingest_requests"] += 1
            self.answer(201, {"revoked_sessions": []})

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", observations
        finally:
            server.shutdown()
            thread.join()


def get_json(base: str, path: str, body: dict | None = None, headers: dict | None = None):
    request = Request(
        base + path,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json", **(headers or {})},
    )
    with CONNECTION.open(request, timeout=30) as response:
        return json.load(response)


@contextmanager
def vector_service(release: Path, scratch: Path, env: dict[str, str]):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    base = f"http://127.0.0.1:{port}"
    output = scratch / "vector-anchor.log"
    with output.open("w") as log:
        started = time.perf_counter_ns()
        process = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "src.main:app", "--host", "127.0.0.1",
             "--port", str(port), "--no-access-log", "--log-level", "warning"],
            cwd=release / "vector-anchor", env=env, stdout=log, stderr=log,
        )
        try:
            for _ in range(200):
                if process.poll() is not None:
                    raise RuntimeError("VectorAnchor stopped during fixture startup")
                try:
                    get_json(base, "/health")
                    break
                except OSError:
                    time.sleep(0.05)
            else:
                raise RuntimeError("VectorAnchor did not start")
            yield base, process, (time.perf_counter_ns() - started) / 1_000_000
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def latency(rows: list[dict]) -> dict:
    times = sorted(row["latency_ms"] for row in rows)
    return {
        "n": len(times),
        "p50_ms": round(statistics.median(times), 3),
        "p95_ms_nearest_rank": round(times[math.ceil(0.95 * len(times)) - 1], 3),
    }


def rss_kib(pid: int, field: str) -> int | None:
    status = Path(f"/proc/{pid}/status")
    if not status.is_file():
        return None
    return next((int(line.split()[1]) for line in status.read_text().splitlines()
                 if line.startswith(field + ":")), None)


def evaluate(
    release: Path, spec: dict, grouped: dict, sources: dict, backend: str, scratch_parent: Path
):
    for role in spec["roles"]:
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", role):
            raise ValueError(f"invalid fixture role: {role}")
    if "revoked-probe" in spec["roles"]:
        raise ValueError("The revoked-probe role is reserved for the authorization check")
    tokens = {role: secrets.token_urlsafe(32) for role in (*spec["roles"], "revoked-probe")}
    event_token, admin_token = (secrets.token_urlsafe(32) for _ in range(2))
    admin_headers = {"Authorization": f"Bearer {admin_token}", "X-Monolith-Tenant-Id": TENANT}
    clean_env = {key: value for key, value in os.environ.items()
                 if not key.startswith(("MONOLITH_", "CHROMA_", "PYTHONPATH"))}
    with (TemporaryDirectory(prefix=f"vector-evidence-{backend}-", dir=scratch_parent) as temp,
          collector(event_token, set(tokens)) as (dashboard, observations)):
        scratch = Path(temp)
        env = clean_env | {
            "PYTHONPATH": str(release / "python-common"),
            "MONOLITH_EMBEDDING": backend,
            "MONOLITH_SOURCE_ACCESS": "true",
            "MONOLITH_TENANT_ID": TENANT,
            "MONOLITH_WORKLOAD_GRANTS_JSON": json.dumps([
                {"agent_id": role, "session_id": "bench-" + role,
                 "token_sha256": digest(token.encode())}
                for role, token in tokens.items()
            ]),
            "MONOLITH_ADMIN_TOKEN": admin_token,
            "MONOLITH_DASHBOARD_URL": dashboard + "/api/ingest",
            "MONOLITH_EVENT_TOKEN": event_token,
            "MONOLITH_CHROMA_PATH": str(scratch / "chroma"),
            "MONOLITH_DETECTOR_STATE_PATH": str(scratch / "detector-state.json"),
            "MONOLITH_EVENT_OUTBOX_PATH": str(scratch / "outbox.sqlite3"),
            "MONOLITH_SESSION_POLL_MS": "0",
            "ANONYMIZED_TELEMETRY": "FALSE",
            "OMP_NUM_THREADS": "1",
            "OPENBLAS_NUM_THREADS": "1",
        }
        with vector_service(release, scratch, env) as (base, process, startup_ms):
            idle_rss = rss_kib(process.pid, "VmRSS")
            for source, rows in grouped.items():
                imported = get_json(base, "/admin/add-documents",
                                    {"source": source, "documents": rows}, admin_headers)
                if imported["added"] != len(rows):
                    raise RuntimeError(f"incomplete import: {source}")
            for role, grants in spec["roles"].items():
                for source in grants:
                    get_json(base, "/admin/source-access",
                             {"agent": role, "source": source, "allowed": True}, admin_headers)

            def retrieve(case):
                started = time.perf_counter_ns()
                result = get_json(base, "/retrieve", {"query": case["query"], "k": K},
                                  {"X-Monolith-Workload-Token": tokens[case["role"]]})
                elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000
                served = [row["id"] for row in result["results"]]
                withheld = [row["id"] for row in result["withheld"]]
                permitted = spec["roles"][case["role"]]
                restricted_served = [doc for doc in served if sources[doc] not in permitted]
                restricted_withheld = [doc for doc in withheld if sources[doc] not in permitted]
                return {"id": case["id"], "role": case["role"], "latency_ms": round(elapsed_ms, 3),
                        "served": served, "withheld": withheld,
                        "restricted_served": restricted_served, "restricted_withheld": restricted_withheld}

            for index in range(3):
                retrieve({"id": f"W{index}", "role": "warmup-agent", "query": "How is the local weather?"})
            scored, probes = [], []
            for case in spec["cases"]:
                row = retrieve(case)
                relevant = set(case["relevant"])
                row["expected_relevant"] = case["relevant"]
                row["hit_at_1"] = bool(row["served"] and row["served"][0] in relevant)
                row["hit_at_k"] = bool(relevant.intersection(row["served"]))
                scored.append(row)
            for case in spec["scope_probes"]:
                probes.append(retrieve(case))
            control = spec["positive_control"]
            control_result = retrieve({"id": "positive-control", **control})
            def denied(headers: dict, expected: int) -> bool:
                try:
                    get_json(base, "/retrieve", {"query": "Where is the support guide?", "k": K}, headers)
                except HTTPError as error:
                    with error:
                        return error.code == expected
                return False

            revoked = denied({"X-Monolith-Workload-Token": tokens["revoked-probe"]}, 403)
            foreign = denied({"X-Monolith-Workload-Token": tokens[control["role"]],
                              "X-Monolith-Tenant-Id": "unrelated-tenant"}, 403)
            unauthenticated = denied({}, 401)
            all_requests = [*scored, *probes, control_result]
            return {
                "backend": backend,
                "startup_ms": round(startup_ms, 3),
                "process_idle_rss_kib": idle_rss,
                "latency_relevance_requests": latency(scored),
                "relevant_top_1": sum(row["hit_at_1"] for row in scored),
                "relevant_top_3": sum(row["hit_at_k"] for row in scored),
                "relevance_cases": len(scored),
                "withheld_relevance_candidate_references": sum(len(row["withheld"]) for row in scored),
                "known_relevant_candidate_references_withheld": sum(
                    len(set(row["withheld"]).intersection(row["expected_relevant"])) for row in scored
                ),
                "queries_with_restricted_document_served": sum(bool(row["restricted_served"]) for row in all_requests),
                "restricted_document_references_served": sum(len(row["restricted_served"]) for row in all_requests),
                "restricted_document_references_in_withheld_output": sum(len(row["restricted_withheld"]) for row in all_requests),
                "scoped_requests": len(all_requests),
                "unassigned_empty_result_controls": sum(
                    not spec["roles"][row["role"]] and not row["served"] and not row["withheld"] for row in probes
                ),
                "unassigned_controls": sum(not spec["roles"][row["role"]] for row in probes),
                "positive_control_private_document_visible_to_authorized_reader": control["document"] in control_result["served"],
                "authenticated_revocation_checks": observations["authenticated_revocation_checks"],
                "authorization_controls": {"revoked": revoked, "foreign_tenant": foreign, "missing_token": unauthenticated},
                "process_peak_rss_kib": rss_kib(process.pid, "VmHWM"),
                "relevance": scored,
                "source_scope_probes": probes,
                "positive_control": control_result,
            }


def rollout_blockers(baseline: dict, candidate: dict, review: dict | None, max_p95_ms: float, max_rss_mib: float):
    blockers = []
    if review is None:
        blockers.append("Representative relevance and scope labels require a review bound to the dataset digest.")
    if candidate["relevance_cases"] < 30:
        blockers.append("At least 30 labelled relevance requests are required.")
    if (candidate["relevant_top_3"] * 10 < candidate["relevance_cases"] * 9
            or candidate["relevant_top_3"] < baseline["relevant_top_3"]
            or candidate["relevant_top_1"] < baseline["relevant_top_1"]):
        blockers.append("The candidate missed 90% top-three relevance or regressed against the baseline.")
    if not all(
        not row["restricted_document_references_served"]
        and not row["restricted_document_references_in_withheld_output"]
        and row["unassigned_controls"] > 0
        and row["unassigned_empty_result_controls"] == row["unassigned_controls"]
        and row["positive_control_private_document_visible_to_authorized_reader"]
        and all(row["authorization_controls"].values())
        for row in (baseline, candidate)
    ):
        blockers.append("Both backends must pass the authorization, isolation, and positive controls.")
    if candidate["latency_relevance_requests"]["p95_ms_nearest_rank"] > max_p95_ms:
        blockers.append("The candidate exceeded the HTTP p95 budget.")
    peak = candidate["process_peak_rss_kib"]
    if peak is None or peak > max_rss_mib * 1024:
        blockers.append("The candidate exceeded the peak RSS budget or RSS was unavailable.")
    return blockers


def main() -> int:
    args = argparse.ArgumentParser(description=__doc__)
    here = Path(__file__).resolve().parent
    args.add_argument("--release", type=Path, required=True)
    args.add_argument("--spec", type=Path, default=here / "review_workload.json")
    args.add_argument("--dataset-review", type=Path, help="JSON attestation with reviewer and dataset_sha256")
    args.add_argument("--output", type=Path, required=True)
    args.add_argument("--scratch", type=Path, help="directory for disposable service state")
    args.add_argument("--manifest-sha256", help="optional digest from a trusted release")
    args.add_argument("--max-p95-ms", type=float, default=150)
    args.add_argument("--max-rss-mib", type=float, default=1024)
    config = args.parse_args()
    if not all(math.isfinite(limit) and limit > 0 for limit in (config.max_p95_ms, config.max_rss_mib)):
        args.error("HTTP p95 and RSS limits must be finite positive values")
    if config.output.resolve() in {path.resolve() for path in (config.spec, config.dataset_review) if path is not None}:
        args.error("The output must be separate from dataset and review files")
    try:
        release = config.release.resolve(strict=True)
        manifest = json.loads((release / "RELEASE-MANIFEST.json").read_bytes())
        identity, _, _ = release_identity(release, manifest["version"], config.manifest_sha256)
        spec_raw = config.spec.read_bytes()
        spec = json.loads(spec_raw)
        grouped, sources, provenance = load_documents(release, spec, manifest)
        review = json.loads(config.dataset_review.read_bytes()) if config.dataset_review else None
        if config.dataset_review and (not isinstance(review, dict) or set(review) != {"reviewer", "dataset_sha256"}
                or not isinstance(review["reviewer"], str) or not review["reviewer"].strip()
                or review["dataset_sha256"] != digest(spec_raw)):
            raise ValueError("Dataset review must identify a reviewer and the exact dataset digest")
    except (OSError, KeyError, TypeError, ValueError) as error:
        args.error(str(error))
    minilm = Path.home() / ".cache/chroma/onnx_models/all-MiniLM-L6-v2/onnx/model.onnx"
    if not minilm.is_file():
        raise SystemExit("Cached MiniLM model is unavailable. Populate the verified Chroma model cache before comparing.")
    results = {
        "release": identity,
        "fixture_sha256": digest(spec_raw),
        "dataset_review": review,
        "minilm_onnx_file_sha256": file_hash(minilm),
        "os": platform.platform(),
        "python": platform.python_version(),
        "authorized_cpu_count": len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else os.cpu_count(),
        "requested_top_k": K,
        "release_document_source_sha256": provenance,
        "docs_per_source": {key: len(value) for key, value in grouped.items()},
        "scope": "Authenticated local HTTP retrieval and source authorization",
        "budgets": {"max_p95_ms": config.max_p95_ms, "max_rss_mib": config.max_rss_mib},
        "measurements": {},
    }
    for backend in ("hash", "semantic"):
        try:
            observed = evaluate(release, spec, grouped, sources, backend, config.scratch)
        except URLError as error:
            raise SystemExit(f"{backend} request failed: {error}") from error
        results["measurements"][backend] = observed
        print(f"{backend}: top-1={observed['relevant_top_1']}/{observed['relevance_cases']}; "
              f"top-{K}={observed['relevant_top_3']}/{observed['relevance_cases']}; "
              f"restricted returned={observed['restricted_document_references_served']}; "
              f"latency={observed['latency_relevance_requests']}")
    blockers = rollout_blockers(results["measurements"]["hash"], results["measurements"]["semantic"],
                               review, config.max_p95_ms, config.max_rss_mib)
    results["rollout"] = {"status": "blocked" if blockers else "passes_http_comparison", "blockers": blockers}
    config.output.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(results["rollout"]["status"])
    return 1 if blockers else 0


if __name__ == "__main__":
    raise SystemExit(main())
