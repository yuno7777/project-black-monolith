"""Set up and run the Project Black Monolith local gateway."""

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

from generate_secrets import generate
from monolith_wrap import (
    REPO_ROOT,
    check_gateway_readiness,
    find_mcp_shield,
    load_dotenv,
    resolve_setting,
    service_urls,
)
from monolith_wrap import main as wrap
from verify_deployment import verify

DEPLOYMENT_SERVICES = {
    "lean": ("dashboard",),
    "standard": ("dashboard", "mcp-shield", "vector-anchor", "trace-audit"),
    "team": ("dashboard", "mcp-shield", "vector-anchor", "trace-audit", "alert-dispatcher"),
}
MODULE_ENDPOINTS = ("MCP_SHIELD_INTERNAL_URL", "VECTOR_ANCHOR_INTERNAL_URL", "TRACE_AUDIT_INTERNAL_URL")
WEBHOOK_SETTINGS = ("MONOLITH_ALERT_WEBHOOK_URL", "MONOLITH_ALERT_WEBHOOK_SECRET")
DATABASE_CONNECTIONS = ("DATABASE_ADMIN_URL", "DATABASE_URL")


class DeploymentError(ValueError):
    """A deployment setting could not be validated."""


def require_https(name: str, value: str) -> None:
    url = urlsplit(value)
    if url.scheme != "https" or not url.hostname or url.username is not None or url.fragment or url.port == 0:
        raise DeploymentError(f"{name} must be an HTTPS URL without embedded credentials or a fragment.")


def validate_managed_database(settings: dict[str, str]) -> None:
    urls = [urlsplit(settings.get(name, "")) for name in DATABASE_CONNECTIONS]
    for url in urls:
        options = parse_qs(url.query, keep_blank_values=True)
        if (
            url.scheme not in {"postgres", "postgresql"} or not url.hostname or not url.username
            or not url.path.strip("/") or url.fragment or options != {"sslmode": ["verify-full"]}
        ):
            raise DeploymentError("Managed PostgreSQL URLs need an explicit database and login, with sslmode=verify-full as the only option.")
    admin, runtime = urls
    if (admin.hostname, admin.port or 5432, unquote(admin.path)) != (
        runtime.hostname, runtime.port or 5432, unquote(runtime.path)
    ) or unquote(admin.username) == unquote(runtime.username):
        raise DeploymentError("Use separate migration and runtime logins on the same managed database endpoint.")


def deploy(profile: str, managed: bool, check: bool) -> int:
    env_file = REPO_ROOT / ".env"
    settings = load_dotenv(env_file) | os.environ
    validated = {}
    try:
        if profile == "lean":
            for name in MODULE_ENDPOINTS:
                require_https(name, settings.get(name, ""))
                validated[name] = settings[name]
        if profile == "team":
            accounts_json = settings.get("OPERATOR_TOKENS_JSON", "")
            try:
                accounts = json.loads(accounts_json)
            except json.JSONDecodeError:
                accounts = None
            if not isinstance(accounts, dict) or not any(
                isinstance(account, dict) and account.get("role") == "admin" for account in accounts.values()
            ):
                raise DeploymentError("OPERATOR_TOKENS_JSON needs a named team admin account.")
            validated["OPERATOR_TOKENS_JSON"] = accounts_json
            url_name, secret_name = WEBHOOK_SETTINGS
            require_https(url_name, settings.get(url_name, ""))
            secret = settings.get(secret_name, "")
            if not 32 <= len(secret) <= 512 or any(char in secret for char in "\r\n\0"):
                raise DeploymentError("Team deployment requires a 32–512 character webhook signing secret.")
            validated.update({name: settings[name] for name in WEBHOOK_SETTINGS})
        if managed:
            validate_managed_database(settings)
            validated.update({name: settings[name] for name in DATABASE_CONNECTIONS})
    except DeploymentError as error:
        print(error, file=sys.stderr)
        return 2
    except ValueError:
        print("Invalid deployment URL.", file=sys.stderr)
        return 2

    project = settings.get("COMPOSE_PROJECT_NAME") or f"monolith-{profile}{'-managed' if managed else ''}"
    overlays = ["standard"] if profile in {"lean", "standard"} else ["team"]
    if profile == "lean":
        overlays.append("lean")
    if managed:
        overlays.append("managed-database")
    command = [
        "docker", "compose", "--project-name", project, "--env-file", str(env_file),
        "--file", str(REPO_ROOT / "docker-compose.yml"),
    ]
    for overlay in overlays:
        command.extend(["--file", str(REPO_ROOT / "packaging" / f"compose.{overlay}.yml")])
    services = DEPLOYMENT_SERVICES[profile]
    print(f"Deployment project {project}. Services selected: {', '.join(services)}", flush=True)
    args = ["config", "--quiet", *services] if check else ["up", "-d", "--build", "--wait", *services]
    try:
        return subprocess.run([*command, *args], cwd=REPO_ROOT, env=os.environ | validated, check=False).returncode
    except FileNotFoundError:
        print("Docker Compose is required.", file=sys.stderr)
        return 2


def init() -> int:
    env_file = REPO_ROOT / ".env"
    try:
        generate(env_file)
    except FileExistsError:
        if not env_file.is_file():
            print("Could not create .env because the path is occupied.", file=sys.stderr)
            return 1
        print("Found an existing .env and kept it in place.")
    except OSError as error:
        print(f"Could not create .env ({error.strerror}).", file=sys.stderr)
        return 1
    else:
        print("Created .env with local development credentials.")
    print("Start the stack with `docker compose up -d --build --wait`.")
    return 0


def doctor(no_mcp: bool) -> int:
    dotenv = load_dotenv(REPO_ROOT / ".env")
    checks = check_gateway_readiness(
        *service_urls(dotenv),
        shield=None if no_mcp else find_mcp_shield(),
        event_token=resolve_setting("MONOLITH_EVENT_TOKEN_MCP_SHIELD", dotenv),
        require_shield=not no_mcp,
    )
    for name, problem in checks:
        if problem:
            print(f"[FAIL] {name}. {problem}")
        else:
            print(f"[OK]   {name}")
    if any(problem for _, problem in checks):
        return 2
    print("Gateway preflight passed.")
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "wrap":
        return wrap(argv[1:])

    parser = argparse.ArgumentParser(prog="monolith", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init", help="create local development credentials")
    doctor_parser = commands.add_parser("doctor", help="check gateway readiness")
    doctor_parser.add_argument(
        "--no-mcp", action="store_true", help="skip the MCP-Shield binary check"
    )
    deploy_parser = commands.add_parser("deploy", help="start a customer-hosted Compose profile")
    deploy_parser.add_argument("profile", choices=DEPLOYMENT_SERVICES)
    deploy_parser.add_argument("--managed-database", action="store_true", help="use a prepared external PostgreSQL database")
    deploy_parser.add_argument("--check", action="store_true", help="validate deployment settings without starting services")
    verifier = commands.add_parser("verify-deployment", help="check installed release, deployed schema, and readiness")
    verifier.add_argument("--version", required=True, help="expected release version")
    verifier.add_argument("--manifest-sha256", help="digest of the manifest from a trusted release")
    verifier.add_argument("--stdio-mcp", action="store_true", help="verify a local MCP-Shield binary instead of its HTTP service")
    verifier.add_argument("--receipt", type=Path, help="verify an exported provider receipt for the signed-in tenant")
    verifier.add_argument("--allow-unsigned-receipt", action="store_true", help="permit a checksum-only receipt")
    commands.add_parser("wrap", help="launch an agent through the gateway")
    args = parser.parse_args(argv)
    if args.command == "init":
        return init()
    if args.command == "deploy":
        return deploy(args.profile, args.managed_database, args.check)
    if args.command == "verify-deployment":
        if args.allow_unsigned_receipt and args.receipt is None:
            verifier.error("--allow-unsigned-receipt requires --receipt")
        return verify(REPO_ROOT, args.version, args.manifest_sha256, args.stdio_mcp, args.receipt, args.allow_unsigned_receipt)
    return doctor(args.no_mcp)


if __name__ == "__main__":
    raise SystemExit(main())
