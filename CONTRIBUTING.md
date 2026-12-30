# Contributing

Issues and pull requests are welcome.

## Running the tests

```sh
python -m unittest discover -s tests -t . -v
python -m secretsniff .
```

No extra packages needed, Python 3.9+ is enough. The second command is the scanner running over this repo; it should come back clean.

## Adding a rule

1. Add a `Rule` to `_RULES` in `secretsniff/rules.py`. Keep the id lowercase-with-dashes, use `high` only for provider-specific formats and `medium` for heuristics. Rules with `min_entropy` set are the ones `--no-entropy` disables.
2. Add a `make_*` helper in `tests/helpers.py` that builds a fake token from pieces at runtime. Don't paste a complete token-looking string into the source, or the repo's own scan will flag it (the existing helpers show the pattern).
3. Add a line to `RULE_CASES` in `tests/test_rules.py` with the rule id and a realistic line of code.
4. Run the tests, the self-scan and update the list in the README.

## Found a bug that exposes secrets?

If `secretsniff` itself prints a raw secret, or you find another issue that could leak data, please use GitHub's private vulnerability reporting instead of a public issue.
