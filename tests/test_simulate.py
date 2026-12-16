import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


def run(*args):
    return subprocess.run([sys.executable, "-m", "routebento", "simulate", *map(str, args), "--json"],
                          cwd=ROOT, capture_output=True, text=True, check=False)


class SimulationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)

    def capture(self, *rows):
        entries = [{
            "request": {"url": url, "headers": [{"name": "Authorization", "value": "secret-auth"}]},
            "pageref": group, "_resourceType": role,
            "serverIPAddress": "192.0.2.77",
        } for url, group, role in rows]
        path = self.directory / "sample.har"
        path.write_text(json.dumps({"log": {"entries": entries}}), encoding="utf-8")
        return path

    def config(self, text):
        path = self.directory / "sample.yaml"
        path.write_text(text, encoding="utf-8")
        return path

    def result(self, *args):
        proc = run(*args)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout)

    def test_fixture_distinguishes_fallback_shadow_and_intentional_split(self):
        data = self.result(EXAMPLES / "website.yaml", EXAMPLES / "website.har",
                           "--target-policy", "Site-Example",
                           "--allow-split", "telemetry.vendor.example")
        self.assertEqual(data["schema_version"], 1)
        self.assertEqual(data["summary"], {
            "hosts": 5, "requests": 6, "distinct_confirmed_policies": 4,
            "requests_by_comparison": {"same_policy": 2, "different_policy": 3, "allowed_split": 1},
        })
        rows = {x["host"]: x for x in data["routes"]}
        self.assertEqual(rows["static.cdn.example"]["route"]["rule"], 2)
        self.assertEqual(rows["static.cdn.example"]["reason"], "intended_exact_rule_shadowed")
        self.assertEqual(rows["static.cdn.example"]["suggestion"]["rule"], 3)
        self.assertEqual(rows["fonts.vendor.example"]["reason"], "fell_through_to_match")
        self.assertEqual(rows["fonts.vendor.example"]["suggestion"]["rule_text"],
                         "DOMAIN,fonts.vendor.example,Site-Example")
        self.assertNotIn("suggestion", rows["telemetry.vendor.example"])

    def test_suggestions_replay_on_a_copy(self):
        fixture = EXAMPLES / "website.yaml"
        trace = EXAMPLES / "website.har"
        flags = ("--target-policy", "Site-Example", "--allow-split", "telemetry.vendor.example")
        initial = self.result(fixture, trace, *flags)
        row = next(x for x in initial["routes"] if x["host"] == "fonts.vendor.example")
        proposal = row["suggestion"]["rule_text"]
        preview = fixture.read_text(encoding="utf-8").replace(
            "  - DOMAIN-SUFFIX,cdn.example,CDN-Example\n  - DOMAIN,static.cdn.example,Site-Example",
            "  - DOMAIN,static.cdn.example,Site-Example\n  - DOMAIN-SUFFIX,cdn.example,CDN-Example",
        ).replace("  - MATCH,DIRECT", f"  - {proposal}\n  - MATCH,DIRECT")
        self.assertEqual(self.result(self.config(preview), trace, *flags)["summary"]["requests_by_comparison"],
                         {"same_policy": 5, "allowed_split": 1})

    def test_inferred_anchor_never_generates_rule_text(self):
        data = self.result(EXAMPLES / "website.yaml", EXAMPLES / "website.har")
        self.assertEqual(data["capture"]["anchor"], "store.example")
        self.assertEqual(data["basis"], "anchor")
        self.assertNotIn("rule_text", json.dumps(data))
        blocked = next(x for x in data["routes"] if x["host"] == "telemetry.vendor.example")
        self.assertEqual(blocked["reason"], "blocked_by_policy")

    def test_provider_snapshot_only_when_explicit_and_no_opaque_guess(self):
        trace = self.capture(("https://main.example/a", "a", "document"),
                             ("https://cdn.site.example/b", "a", "image"),
                             ("https://not-site.example/b", "a", "font"),
                             ("https://exact.example/b", "a", "font"),
                             ("https://www.exact.example/b", "a", "font"))
        config = self.config("""rule-providers:
  cached: {type: http, behavior: domain, url: 'https://secret.invalid/subscription'}
rules: ['RULE-SET,cached,REJECT', 'MATCH,DIRECT']
""")
        provider = self.directory / "domain.yaml"
        provider.write_text("payload: ['+.site.example', 'exact.example']", encoding="utf-8")
        unresolved = self.result(config, trace)
        self.assertEqual(unresolved["summary"]["requests_by_comparison"], {"undetermined": 5})
        self.assertNotIn("rule_text", json.dumps(unresolved))
        known = self.result(config, trace, "--domain-provider", f"cached={provider}")
        rows = {x["host"]: x for x in known["routes"]}
        for host in ("cdn.site.example", "exact.example"):
            self.assertEqual(rows[host]["route"]["policy"], "REJECT")
        for host in ("not-site.example", "www.exact.example"):
            self.assertEqual(rows[host]["route"]["policy"], "DIRECT")
        self.assertNotIn("secret.invalid", json.dumps(known))
        provider.write_text("payload: ['*.site.example']", encoding="utf-8")
        self.assertEqual(run(config, trace, "--domain-provider", f"cached={provider}").returncode, 2)

    def test_multiple_pages_and_sensitive_trace_fields(self):
        capture = self.capture(("https://one.example/private?token=secret-path", "private-page", "document"),
                               ("https://two.example/?token=secret-path", "second-page", "xhr"),
                               ("data:secret", "second-page", "image"))
        config = self.config("rules: ['MATCH,DIRECT']")
        invalid = run(config, capture)
        self.assertEqual(invalid.returncode, 2)
        self.assertIn("--page 1 through 2", invalid.stderr)
        output = run(config, capture, "--page", 2)
        self.assertEqual(output.returncode, 0, output.stderr)
        report = json.loads(output.stdout)
        self.assertEqual(report["basis"], "no_baseline")
        self.assertEqual(report["capture"]["ignored_entries"], 1)
        self.assertEqual(report["routes"][0]["host"], "two.example")
        for secret in ("secret-auth", "secret-path", "private-page", "second-page", "192.0.2.77"):
            self.assertNotIn(secret, output.stdout + output.stderr)
        self.assertEqual(self.result(config, capture, "--page", 2, "--anchor", "two.example")["basis"],
                         "anchor")
        self.assertEqual(run(config, capture, "--page", 2, "--allow-split", "one.example").returncode, 2)

    def test_direct_node_labels_remain_hidden_and_rules_are_read_only(self):
        config = self.config("""proxies:
  - {name: hidden-a, server: sensitive.invalid}
  - {name: hidden-b}
rules: ['DOMAIN,main.example,hidden-a', 'MATCH,hidden-b']
""")
        trace = self.capture(("https://main.example/", None, "document"),
                             ("https://other.example/", None, "image"))
        before = config.read_bytes(), trace.read_bytes()
        report = run(config, trace)
        self.assertEqual(report.returncode, 0, report.stderr)
        for secret in ("hidden-a", "hidden-b", "sensitive.invalid"):
            self.assertNotIn(secret, report.stdout + report.stderr)
        self.assertEqual(json.loads(report.stdout)["summary"]["distinct_confirmed_policies"], 2)
        self.assertEqual((config.read_bytes(), trace.read_bytes()), before)

    def test_invalid_capture_messages_do_not_print_raw_trace(self):
        config = self.config("rules: ['MATCH,DIRECT']")
        trace = self.directory / "bad.har"
        trace.write_text('{"secret-token":', encoding="utf-8")
        result = run(config, trace)
        self.assertEqual(result.returncode, 2)
        self.assertNotIn("secret-token", result.stdout + result.stderr)
