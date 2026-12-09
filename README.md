# secretsniff

Scans files for accidentally committed API keys, passwords and tokens.

```sh
python -m secretsniff .
```

Currently knows about AWS access keys, GitHub and Slack tokens, Stripe keys, PEM private key headers and generic `password = "..."` style assignments.

Findings print a masked preview so the secret doesn't end up in logs. Exit code is 1 when something is found, 0 when clean.

## Ignore file

Put globs in `.secretsniffignore` where you run the command:

```
.env
*.lock
tests/fixtures/
```

`!pattern` re-includes something matched earlier. Lines can be silenced in code with `# secretsniff:ignore`, or on the previous line with `secretsniff:ignore-next-line`. `--exclude` does the same thing for a single run.

## TODO

- scan staged changes only
- more providers
- tests + CI

License: MIT
