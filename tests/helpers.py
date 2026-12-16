"""Shared fixtures for the secretsniff test-suite.

Fake credentials are assembled at runtime from fragments so that this
repository never contains a complete token-shaped string on one line.
"""

from __future__ import annotations

import contextlib
import io
import os
import subprocess
from pathlib import Path
from typing import Iterator, Sequence, Tuple

from secretsniff.cli import main


def make_aws_key() -> str:
    return "AKIA" + "Z7Q2W8E4R6T1Y5U3"


def make_github_token() -> str:
    return "ghp_" + "a1B2c3D4e5" * 4


def make_github_fine_grained() -> str:
    return "github_pat_" + "A1b2C3d4E5" * 4


def make_gitlab_token() -> str:
    return "glpat-" + "aB3dE6gH9j" * 2


def make_slack_token() -> str:
    return "xoxb-" + "123456789012-" + "aBcDeFgHiJkLmNoPqRsTuVwX"


def make_slack_webhook() -> str:
    return (
        "https://hooks.slack.com/services/"
        + "T00000000/B00000000/"
        + "aBcDeFgHiJkLmNoPqRsTuVwX"
    )


def make_stripe_key() -> str:
    return "sk_live_" + "aB3dE6gH9jK2mN5pQ8sT"


def make_google_api_key() -> str:
    return "AIza" + "Ab3" * 11 + "Cd"


def make_google_oauth_secret() -> str:
    return "GOCSPX-" + "aB3dE6gH9jK2mN5pQ8sT"


def make_sendgrid_key() -> str:
    return (
        "SG."
        + "aB3dE6gH9jK2mN5pQ8sT" * 2
        + "."
        + "zY7xW6vU5tS4rQ3pO2nM" * 2
    )


def make_npm_token() -> str:
    return "npm_" + "aB3dE6gH9jK2mN5pQ8sT" * 2


def make_pypi_token() -> str:
    return "pypi-AgEIcHlwaS5vcmc" + "aB3dE6gH9jK2mN5pQ8sT" * 2


def make_openai_key() -> str:
    return "sk-" + "aB3dE6gH9jK2mN5pQ8sT" * 2


def make_openai_project_key() -> str:
    return "sk-proj-" + "aB3dE6gH9jK2mN5pQ8sT" * 2


def make_anthropic_key() -> str:
    return "sk-ant-" + "api03-" + "aB3dE6gH9jK2mN5pQ8sT" * 2


def make_private_key_header() -> str:
    return "-----BEGIN " + "RSA PRIVATE KEY-----"


def make_jwt() -> str:
    return (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        + "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ."
        + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )


def make_url_with_credentials() -> str:
    return "postgres://admin:" + "s3cr3tP4ssw0rd" + "@db.internal:5432/app"


def make_telegram_token() -> str:
    return "123456789:" + "aB3dE6gH9jK2mN5pQ8sTzY7xW6vU5tS4rQ3"


def make_discord_webhook() -> str:
    return (
        "https://discord.com/api/webhooks/123456789012345678/"
        + "aB3dE6gH9jK2mN5pQ8sTzY7xW6vU5tS4rQ3"
    )


def make_opaque_token() -> str:
    return "aB3dE6gH9j" + "K2mN5pQ8sTzY7xW6vU5tS4rQ3"


def make_generic_password() -> str:
    return "s3cr3tP4ssw0rd!"


def assign(key: str, value: str, op: str = "=") -> str:
    """Build a ``key <op> "value"`` line at runtime.

    Building fixture lines instead of writing them literally keeps this
    repository clean when secretsniff scans itself.
    """
    return f'{key} {op} "{value}"'


def dict_entry(key: str, value: str) -> str:
    """Build a ``{"key": "value"}`` line at runtime."""
    return f'{{"{key}": "{value}"}}'


@contextlib.contextmanager
def working_directory(path) -> Iterator[None]:
    previous = os.getcwd()
    os.chdir(str(path))
    try:
        yield
    finally:
        os.chdir(previous)


def run_git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", *args],
        cwd=str(repo),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )


def init_git_repo(repo: Path) -> None:
    run_git(repo, "init", "-q")
    run_git(repo, "config", "user.email", "test@example.com")
    run_git(repo, "config", "user.name", "Test User")


def run_cli(args: Sequence[str]) -> Tuple[int, str, str]:
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = main(list(args))
    return code, stdout.getvalue(), stderr.getvalue()
