# secretsniff

A small command line tool I wrote to stop myself from pushing API keys and passwords to GitHub by accident.

It checks files (or just what you have staged in git) for common secret formats and prints a masked preview like `AKIA************Y5U3`, so the real value never ends up in your terminal scrollback or CI logs.

```text
HIGH    aws-access-key-id  config/settings.py:1:22
        AWS access key ID - AKIA************Y5U3
HIGH    stripe-key  config/settings.py:5:24
        Stripe secret or restricted API key - sk_l************Q8sT
HIGH    github-token  src/api.js:1:16
        GitHub token - ghp_************D4e5
MEDIUM  generic-secret  src/api.js:2:21
        Hardcoded secret assigned to a secret-like key - s3cr*******0rd!

Found 4 potential secrets in 2 files (scanned 2 files): 3 high, 1 medium.
```

## Install

It's not on PyPI, install it straight from GitHub with [pipx](https://pipx.pypa.io/):

```sh
pipx install git+https://github.com/Jinxas0/secretsniff
```

Or from a clone:

```sh
git clone https://github.com/Jinxas0/secretsniff
cd secretsniff
pip install .
```

Python 3.9 or newer, no dependencies. You can also skip installing and run `python -m secretsniff .` from the repo folder.

## Usage

```sh
secretsniff              # scan the current folder
secretsniff --staged     # scan only what is staged for the next commit
secretsniff src config   # scan specific paths
```

| Option | What it does |
| --- | --- |
| `--staged` | Check the git index instead of files on disk (works before the first commit too) |
| `--json` | Print findings as JSON |
| `--no-entropy` | Skip the two heuristic rules (`generic-secret` and `bearer-token`) |
| `--exclude PATTERN` | Skip files/dirs matching a glob, can be repeated |
| `--ignore-file FILE` | Use a different ignore file |
| `--max-size BYTES` | Skip files larger than this, default is 2 MiB |
| `--no-color` | No ANSI colors (also respects `NO_COLOR`) |
| `--version` | Print the version |

Exit codes are `0` when nothing is found, `1` when something is found and `2` for bad arguments, missing paths or git errors.

### Hiding false positives

Put patterns in `.secretsniffignore` in the folder you run the command from. It's gitignore-ish, one per line, `#` for comments:

```gitignore
# local config
.env
.env.*
!.env.example

*.lock
tests/fixtures/

# anchored to the root of what's being scanned
config/local.json
```

Patterns without a slash match a name at any depth (`*.env`, `node_modules`), patterns with a slash are anchored to the scanned root, and `!` re-includes something matched earlier. The last matching line wins.

For one-off runs use `--exclude`:

```sh
secretsniff --exclude "tests/fixtures/*" --exclude "*.lock"
```

You can also silence single lines in code:

```python
LEGACY_TOKEN = "..."  # secretsniff:ignore

# secretsniff:ignore-next-line
TEST_FIXTURE = "..."
```

Files you pass directly on the command line are always scanned, even if an ignore rule matches them.

## What it looks for

High confidence (specific formats, usually real):

- AWS access key IDs (`AKIA...`, `ASIA...`)
- GitHub tokens (`ghp_...`, `gho_...`, `github_pat_...`)
- GitLab personal access tokens (`glpat-...`)
- Slack tokens (`xoxb-...`) and incoming webhook URLs
- Stripe secret and restricted keys (`sk_live_...`, `rk_test_...`)
- Google API keys (`AIza...`) and OAuth client secrets (`GOCSPX-...`)
- SendGrid (`SG....`), npm (`npm_...`) and PyPI (`pypi-...`) tokens
- OpenAI (`sk-...`, `sk-proj-...`) and Anthropic (`sk-ant-...`) keys
- Private key headers (PEM, RSA, EC, OpenSSH, encrypted private keys, PGP)
- Telegram bot tokens and Discord webhook URLs

Medium confidence (heuristics, worth a look):

- JSON Web Tokens
- passwords embedded in URLs, like a `postgres://` connection string with `user:pass@host`
- opaque `Bearer` tokens
- `password = "..."`, `api_key = "..."` style assignments where the value looks random

The last two only fire when the value is at least 12 characters long and has enough entropy. Placeholders (`your_api_key_here`, `changeme...`, `xxxxxxxx`, `${ENV_VAR}`, `{{ vault }}`), pure numbers and URLs are skipped. If you only want the provider rules, use `--no-entropy`.

All rules live in one tuple in `secretsniff/rules.py`, so adding your own is just another regex.

## Pre-commit hook

With the [pre-commit](https://pre-commit.com/) framework, add this to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/Jinxas0/secretsniff
    rev: v1.0.0
    hooks:
      - id: secretsniff
```

Without the framework:

```sh
printf '#!/bin/sh\nexec secretsniff --staged\n' > .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```

In CI, install the package from source and run it over the repo:

```yaml
- uses: actions/checkout@v4
- uses: actions/setup-python@v5
  with:
    python-version: "3.12"
- run: pip install .
- run: secretsniff .
```

## JSON output

`--json` gives you the same findings (still no raw secrets) and keeps the same exit codes:

```json
{
  "findings": [
    {
      "rule": "aws-access-key-id",
      "description": "AWS access key ID",
      "severity": "high",
      "path": "config/settings.py",
      "line": 1,
      "column": 22,
      "preview": "AKIA************Y5U3"
    }
  ],
  "summary": {
    "files_scanned": 1,
    "findings": 1,
    "by_severity": {
      "high": 1
    }
  }
}
```

## Known limits

- **No git history.** It only looks at files on disk or the index. If a key is already pushed, rotate it; for digging through old commits use something like gitleaks or trufflehog.
- **Regexes plus a bit of entropy math.** Unusual formats can slip through and random-looking values can be false positives. High findings are much more reliable than medium ones.
- **Line by line.** A PEM key is caught by its header line, but a secret split over several lines won't be reassembled.
- **Skipped by default:** binaries (NUL byte in the first 8 KiB), files over `--max-size`, and folders like `.git`, `node_modules`, `.venv`, `venv`, `vendor`, `dist`, `build`, `target`, `__pycache__` and a few more.
- **Previews still show the first and last 4 characters**, so don't paste the output somewhere you wouldn't post a hint of the key.

## Development

```sh
python -m unittest discover -s tests -t . -v
python -m secretsniff .
```

No dependencies, just Python 3.9+. I've run the tests on Windows with 3.9, 3.12 and 3.14; CI also runs them on Linux and macOS.

Things I might add at some point:

- more providers (Azure, Twilio, ...)
- a config file to turn individual rules on or off
- optional scanning of git history (probably not, gitleaks already does that well)

## License

MIT
