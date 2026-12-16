"""Tests for rules, masking and line-level scanning."""

from __future__ import annotations

import unittest

from secretsniff.rules import (
    ENTROPY_RULE_IDS,
    RULES,
    mask_secret,
    scan_lines,
    shannon_entropy,
)
from tests.helpers import (
    assign,
    dict_entry,
    make_anthropic_key,
    make_aws_key,
    make_discord_webhook,
    make_generic_password,
    make_github_fine_grained,
    make_github_token,
    make_gitlab_token,
    make_google_api_key,
    make_google_oauth_secret,
    make_jwt,
    make_npm_token,
    make_opaque_token,
    make_openai_key,
    make_openai_project_key,
    make_private_key_header,
    make_pypi_token,
    make_sendgrid_key,
    make_slack_token,
    make_slack_webhook,
    make_stripe_key,
    make_telegram_token,
    make_url_with_credentials,
)

RULE_CASES = [
    ("aws-access-key-id", lambda: assign("aws_access_key_id", make_aws_key())),
    ("github-token", lambda: assign("GITHUB_TOKEN", make_github_token())),
    ("github-token", lambda: assign("token", make_github_fine_grained(), op=":")),
    ("gitlab-token", lambda: assign("GITLAB_TOKEN", make_gitlab_token())),
    ("slack-token", lambda: assign("SLACK_BOT_TOKEN", make_slack_token())),
    ("slack-webhook", lambda: assign("SLACK_WEBHOOK", make_slack_webhook())),
    ("stripe-key", lambda: assign("STRIPE_KEY", make_stripe_key())),
    ("google-api-key", lambda: assign("maps_key", make_google_api_key())),
    (
        "google-oauth-client-secret",
        lambda: assign("client_secret", make_google_oauth_secret()),
    ),
    ("sendgrid-api-key", lambda: assign("SENDGRID_API_KEY", make_sendgrid_key())),
    ("npm-token", lambda: "//registry.npmjs.org/:_authToken=" + make_npm_token()),
    ("pypi-token", lambda: assign("password", make_pypi_token())),
    ("openai-api-key", lambda: assign("OPENAI_API_KEY", make_openai_key())),
    ("openai-api-key", lambda: assign("key", make_openai_project_key())),
    ("anthropic-api-key", lambda: assign("ANTHROPIC_API_KEY", make_anthropic_key())),
    ("private-key", lambda: make_private_key_header()),
    ("jwt", lambda: "Authorization: Bearer " + make_jwt()),
    ("bearer-token", lambda: "Authorization: Bearer " + make_opaque_token()),
    ("url-credentials", lambda: assign("DATABASE_URL", make_url_with_credentials())),
    ("telegram-bot-token", lambda: assign("TELEGRAM_BOT_TOKEN", make_telegram_token())),
    ("discord-webhook", lambda: assign("WEBHOOK_URL", make_discord_webhook())),
    ("generic-secret", lambda: assign("password", make_generic_password())),
    ("generic-secret", lambda: assign("client_secret", make_generic_password())),
    ("generic-secret", lambda: dict_entry("api_key", make_generic_password())),
    ("generic-secret", lambda: assign("API_KEY", make_generic_password(), op=":=")),
    ("generic-secret", lambda: assign("DB_PASSWORD", make_generic_password())),
    ("generic-secret", lambda: assign("jwt_secret", make_generic_password())),
    ("generic-secret", lambda: assign("dbPassword", make_generic_password(), op=":")),
    ("generic-secret", lambda: assign("x-api-key", make_generic_password(), op=":")),
]


class RuleRegistryTests(unittest.TestCase):
    def test_rule_ids_are_unique(self):
        ids = [rule.id for rule in RULES]
        self.assertEqual(len(ids), len(set(ids)))

    def test_rule_ids_are_lowercase_kebab_case(self):
        for rule in RULES:
            with self.subTest(rule=rule.id):
                self.assertRegex(rule.id, r"^[a-z0-9]+(?:-[a-z0-9]+)*$")

    def test_severities_are_known(self):
        for rule in RULES:
            with self.subTest(rule=rule.id):
                self.assertIn(rule.severity, ("high", "medium"))

    def test_entropy_rules_registered(self):
        self.assertEqual(ENTROPY_RULE_IDS, {"generic-secret", "bearer-token"})


class RuleDetectionTests(unittest.TestCase):
    def test_each_rule_matches_its_fixture(self):
        for rule_id, build_line in RULE_CASES:
            with self.subTest(rule=rule_id, line=build_line()):
                findings = scan_lines(build_line(), "sample.py")
                self.assertEqual([f.rule_id for f in findings], [rule_id])
                self.assertEqual(findings[0].path, "sample.py")
                self.assertEqual(findings[0].line, 1)

    def test_specific_rule_wins_over_generic_rule(self):
        token = make_github_token()
        findings = scan_lines(f'GITHUB_TOKEN = "{token}"', "sample.py")
        self.assertEqual([f.rule_id for f in findings], ["github-token"])
        self.assertNotIn(token, findings[0].preview)

    def test_bearer_rule_is_used_for_opaque_tokens(self):
        token = make_opaque_token()
        findings = scan_lines("Authorization: Bearer " + token, "sample.py")
        self.assertEqual([f.rule_id for f in findings], ["bearer-token"])
        self.assertNotIn(token, findings[0].preview)

    def test_several_findings_on_one_line(self):
        line = f"A={make_aws_key()} B={make_gitlab_token()}"
        findings = scan_lines(line, "sample.py")
        self.assertEqual(
            [f.rule_id for f in findings], ["aws-access-key-id", "gitlab-token"]
        )
        self.assertEqual(findings[0].column, 3)
        self.assertGreater(findings[1].column, findings[0].column)

    def test_line_numbers_and_columns(self):
        secret = make_generic_password()
        text = "\n".join(["x = 1", "y = 2", f'password = "{secret}"', ""])
        findings = scan_lines(text, "app.py")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, 3)
        self.assertEqual(findings[0].column, len('password = "') + 1)

    def test_disabled_rules_are_skipped(self):
        text = assign("password", make_generic_password()) + "\n" + assign("key", make_aws_key())
        findings = scan_lines(text, "app.py", disabled_rules={"generic-secret"})
        self.assertEqual([f.rule_id for f in findings], ["aws-access-key-id"])


class PlaceholderTests(unittest.TestCase):
    def test_placeholder_values_are_not_flagged(self):
        lines = [
            'api_key = "your_api_key_here"',
            'password = "changeme123456"',
            'token = "xxxxxxxxxxxxxxxx"',
            'secret = "${SECRET_TOKEN_VALUE}"',
            'token = "{{ vault_token_value }}"',
            'password = "aaaaaaaaaaaaaaaa"',
            'password = "abababababababab"',
            'password = "1234567890123456"',
            'api_key = "placeholder_value"',
            'token = "https://example.com/token"',
            'password = "short"',
            'token = "<insert-token-here>"',
        ]
        for line in lines:
            with self.subTest(line=line):
                self.assertEqual(scan_lines(line, "sample.py"), [])

    def test_keywords_without_assignment_are_not_flagged(self):
        lines = [
            "password = get_password()",
            "token = os.environ.get('TOKEN')",
            "tokenizer = 'abcdefghijklmnopqrstuvwxyz'",
            "if password == other_password:",
        ]
        for line in lines:
            with self.subTest(line=line):
                self.assertEqual(scan_lines(line, "sample.py"), [])


class InlineIgnoreTests(unittest.TestCase):
    def test_same_line_ignore(self):
        secret = make_aws_key()
        findings = scan_lines(
            f'AWS_KEY = "{secret}"  # secretsniff:ignore', "sample.py"
        )
        self.assertEqual(findings, [])

    def test_ignore_next_line(self):
        secret = make_aws_key()
        text = f"# secretsniff:ignore-next-line\nAWS_KEY = \"{secret}\"\nOTHER = \"{secret}\""
        findings = scan_lines(text, "sample.py")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, 3)

    def test_ignore_comment_does_not_leak_to_following_line(self):
        secret = make_aws_key()
        text = f'AWS_KEY = "{secret}"  # secretsniff:ignore\nAWS_KEY_2 = "{secret}"'
        findings = scan_lines(text, "sample.py")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, 2)


class MaskingTests(unittest.TestCase):
    def test_mask_keeps_short_secrets_hidden(self):
        self.assertEqual(mask_secret("abc"), "***")
        self.assertEqual(mask_secret("abcdefgh"), "********")

    def test_mask_keeps_edges_for_long_secrets(self):
        key = make_aws_key()
        preview = mask_secret(key)
        self.assertTrue(preview.startswith("AKIA"))
        self.assertTrue(preview.endswith("5U3"))
        self.assertIn("*", preview)
        self.assertNotIn(key, preview)

    def test_mask_caps_length(self):
        preview = mask_secret("a" * 200 + "b" * 200)
        self.assertEqual(len(preview), 4 + 12 + 4)

    def test_findings_never_expose_raw_secret(self):
        for rule_id, build_line in RULE_CASES:
            with self.subTest(rule=rule_id):
                line = build_line()
                findings = scan_lines(line, "sample.py")
                self.assertTrue(findings)
                for finding in findings:
                    self.assertNotIn(finding.severity, ("", None))
                    self.assertTrue(finding.preview)
                    self.assertIn("*", finding.preview)


class EntropyTests(unittest.TestCase):
    def test_entropy_of_uniform_string_is_zero(self):
        self.assertEqual(shannon_entropy("aaaaaaaa"), 0.0)
        self.assertEqual(shannon_entropy(""), 0.0)

    def test_entropy_of_two_symbols(self):
        self.assertAlmostEqual(shannon_entropy("abab"), 1.0)

    def test_entropy_of_four_symbols(self):
        self.assertAlmostEqual(shannon_entropy("abcd"), 2.0)


if __name__ == "__main__":
    unittest.main()
