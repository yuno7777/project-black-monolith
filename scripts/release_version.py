"""Validate release versions and select one for GitHub Actions packaging."""

import os
import re
from pathlib import Path

DEFAULT_VERSION = "0.3.0-rc.1"


def validate_version(version: str) -> str:
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9.]+)?", version):
        raise ValueError("Version must be a semantic version without path separators")
    return version


def select_version(event: str, ref_type: str, ref_name: str, requested_version: str) -> str:
    if event == "pull_request":
        return DEFAULT_VERSION
    if event == "workflow_dispatch":
        return validate_version(requested_version)
    if event == "push" and ref_type == "tag" and ref_name.startswith("v"):
        return validate_version(ref_name[1:])
    raise ValueError("Release packaging requires a pull request, manual version, or v-prefixed tag")


if __name__ == "__main__":
    try:
        version = select_version(
            os.environ["GITHUB_EVENT_NAME"],
            os.environ.get("GITHUB_REF_TYPE", ""),
            os.environ.get("GITHUB_REF_NAME", ""),
            os.environ.get("MONOLITH_REQUESTED_RELEASE_VERSION", ""),
        )
    except ValueError as error:
        raise SystemExit(str(error)) from None

    with Path(os.environ["GITHUB_ENV"]).open("a", encoding="utf-8", newline="\n") as env_file:
        env_file.write(f"MONOLITH_RELEASE_VERSION={version}\n")
