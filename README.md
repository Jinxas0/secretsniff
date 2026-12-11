# secretsniff

Scans files for accidentally committed API keys, passwords and tokens.

```sh
python -m secretsniff .           # current folder
python -m secretsniff --staged    # only what's staged for the next commit
```

Currently knows about AWS access keys, GitHub and Slack tokens, Stripe keys, PEM private key headers and generic `password = "..."` style assignments.

Findings print a masked preview so the secret doesn't end up in logs. Exit code is 1 when something is found, 0 when clean.

## Pre-commit

With the pre-commit framework, add this to `.pre-commit-config.yaml`:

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

## Ignore file

Put globs in `.secretsniffignore` where you run the command:

```
.env
*.lock
tests/fixtures/
```

`!pattern` re-includes something matched earlier. Lines can be silenced in code with `# secretsniff:ignore`, or on the previous line with `secretsniff:ignore-next-line`. `--exclude` does the same thing for a single run. Files passed directly as arguments are always scanned.

## TODO

- more providers
- tests + CI

License: MIT
