# secretsniff

Scans files for accidentally committed API keys, passwords and tokens.

```sh
python -m secretsniff .
```

Currently knows about AWS access keys, GitHub and Slack tokens, Stripe keys, PEM private key headers and generic `password = "..."` style assignments.

Findings print a masked preview so the secret doesn't end up in logs. Exit code is 1 when something is found, 0 when clean.

## TODO

- scan staged changes only
- ignore file
- more providers
- tests + CI

License: MIT
