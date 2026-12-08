"""Verify a packaged Monolith deployment without changing its database or providers."""

import hashlib
import json
import os
import re
import subprocess
from contextlib import suppress
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit
from urllib.request import Request

from monolith_wrap import _is_loopback_host, _opener, find_mcp_shield, load_dotenv, service_urls

SCHEMA = "contracts/schemas/event-envelope.v2.schema.json"
MANIFEST = "RELEASE-MANIFEST.json"
DIGEST = re.compile(r"[a-f0-9]{64}")
COMMIT = re.compile(r"[a-f0-9]{40}")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9.]+)?")
MODULES = {"mcp-shield", "vector-anchor", "trace-audit"}


def file_hash(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def release_identity(root: Path, version: str, pinned_manifest: str | None):
    raw = (root / MANIFEST).read_bytes()
    manifest_sha256 = hashlib.sha256(raw).hexdigest()
    if pinned_manifest is not None and pinned_manifest != manifest_sha256:
        raise ValueError("The installed manifest does not match the pinned digest.")
    data = json.loads(raw)
    if (not isinstance(data, dict) or not VERSION.fullmatch(version) or data.get("version") != version
            or not isinstance(data.get("commit"), str) or not COMMIT.fullmatch(data["commit"])
            or not isinstance(data.get("files"), dict) or SCHEMA not in data["files"]):
        raise ValueError("Release manifest is invalid or its version is unexpected.")
    files = data["files"]
    for name, digest in files.items():
        relative = PurePosixPath(name)
        path = root / name
        if (relative.is_absolute() or ".." in relative.parts or "\\" in name or path.is_symlink()
                or not path.resolve().is_relative_to(root) or not isinstance(digest, str)
                or not DIGEST.fullmatch(digest) or not path.is_file() or file_hash(path) != digest):
            raise ValueError("An installed release file is missing, unsafe, or altered.")
    migrations = {
        PurePosixPath(name).name: digest for name, digest in files.items()
        if str(PurePosixPath(name).parent) == "supabase/migrations" and name.endswith(".sql")
    }
    if not migrations:
        raise ValueError("The release contains no migration manifest.")
    return {
        "version": version, "commit": data["commit"], "schema_sha256": files[SCHEMA],
        "manifest_sha256": manifest_sha256,
    }, len(files), migrations


def deployed_runtime(base: str, token: str):
    url = urlsplit(base)
    if (not url.hostname or url.username is not None or url.password is not None or url.query or url.fragment
            or not (url.scheme == "https" or (url.scheme == "http" and _is_loopback_host(url.hostname)))
            or not re.fullmatch(r"[A-Za-z0-9._~+/=-]{16,512}", token)):
        raise ValueError("Use HTTPS or loopback HTTP and a valid operator token.")
    request = Request(base.rstrip("/") + "/api/deployment", headers={"Authorization": f"Bearer {token}"})
    with _opener(use_proxy=False).open(request, timeout=10) as response:
        payload = json.loads(response.read(256 * 1024))
    if not isinstance(payload, dict) or not isinstance(payload.get("modules"), list):
        raise ValueError("Invalid deployment response.")
    return payload


def verify(root: Path, version: str, pin: str | None, stdio_mcp: bool, receipt: Path | None, unsigned: bool) -> int:
    report = {"checks": {}}
    checks = report["checks"]
    root = root.resolve()
    settings = load_dotenv(root / ".env") | os.environ
    try:
        identity, count, migrations = release_identity(root, version, pin)
    except (OSError, ValueError):
        checks["installed_release"] = {"ok": False, "detail": "Release files, version, or pinned manifest failed verification."}
        print(json.dumps(report, indent=2, sort_keys=True))
        return 1
    report["release"] = identity
    checks["installed_release"] = {"ok": True, "files": count, "manifest_pinned": pin is not None}

    runtime = {}
    with suppress(OSError, ValueError):
        runtime = deployed_runtime(service_urls(settings)[0], settings.get("MONOLITH_OPERATOR_TOKEN", ""))
    checks["runtime_identity"] = {"ok": runtime.get("release") == identity}
    checks["database_ready"] = {"ok": runtime.get("database") is True}
    mods = {row.get("module"): row.get("reachable") is True for row in runtime.get("modules", []) if isinstance(row, dict)}
    if stdio_mcp:
        # In stdio mode the protected binary runs on the gateway host.
        checks["mcp_shield_binary"] = {"ok": find_mcp_shield() is not None}
    for name in sorted(MODULES - ({"mcp-shield"} if stdio_mcp else set())):
        checks[name] = {"ok": mods.get(name, False)}
    actual = runtime.get("migrations")
    if isinstance(actual, dict):
        checks["migration_checksums"] = {
            "ok": actual == migrations, "expected": len(migrations), "applied": len(actual),
            "missing": len(migrations.keys() - actual.keys()), "unexpected": len(actual.keys() - migrations.keys()),
            "changed": sum(actual[name] != migrations[name] for name in actual.keys() & migrations.keys()),
        }
    else:
        checks["migration_checksums"] = {"ok": False, "detail": "Could not read checksums from the deployed migration ledger."}

    if receipt is not None:
        tenant = runtime.get("tenant_id")
        options = ["--allow-unsigned"] if unsigned else []
        valid = False
        if isinstance(tenant, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", tenant):
            try:
                check = subprocess.run(
                    ["node", str(root / "dashboard/scripts/verify-evidence.mjs"), *options, "--receipt-tenant", tenant,
                     str(receipt.resolve())], env=os.environ | {
                        "MONOLITH_EVIDENCE_SIGNING_SECRET": settings.get("MONOLITH_EVIDENCE_SIGNING_SECRET", "")
                    }, capture_output=True, timeout=15, check=False,
                )
                valid = check.returncode == 0
            except (OSError, subprocess.TimeoutExpired):
                pass
        checks["provider_receipt"] = {"ok": valid, "signature_required": not unsigned}
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if all(result["ok"] for result in checks.values()) else 1
