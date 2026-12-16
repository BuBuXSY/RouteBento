import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from routebento.cli import Invalid, Profile, load_config


ROOT = Path(__file__).resolve().parents[1]


def run(*args):
    return subprocess.run([sys.executable, "-m", "routebento", *map(str, args)],
                          cwd=ROOT, capture_output=True, text=True, check=False)


class RouteBentoTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.config = Path(self.tmp.name) / "test.yaml"

    def put(self, contents):
        self.config.write_text(contents, encoding="utf-8")
        return self.config

    def profile(self, contents):
        return Profile(load_config(self.put(contents)))

    def test_fixture_regression_and_finance_unchanged(self):
        result = run("diff", ROOT / "examples/before.yaml", ROOT / "examples/after.yaml",
                     "search.example", "api.finance.example", "--require-known", "--json")
        self.assertEqual(result.returncode, 3, result.stderr)
        data = json.loads(result.stdout)
        search, finance = data["routes"]
        self.assertEqual(search["change"], "changed")
        self.assertEqual(search["before"]["policy"], "Asia-Example")
        self.assertEqual(search["after"]["policy"], "US-Example")
        self.assertEqual(finance["change"], "same_policy")
        self.assertEqual(finance["after"]["policy"], "DIRECT")

    def test_dot_boundary_and_case(self):
        p = self.profile("rules: ['DOMAIN-SUFFIX,foo.example,DIRECT', 'MATCH,REJECT']")
        for host in ("foo.example", "WWW.FoO.Example."):
            self.assertEqual(p.explain(host)["policy"], "DIRECT")
        self.assertEqual(p.explain("notfoo.example")["policy"], "REJECT")

    def test_ip_families(self):
        p = self.profile("rules: ['IP-CIDR,192.0.2.0/24,DIRECT,no-resolve', 'IP-CIDR6,2001:db8::/32,DIRECT', 'MATCH,REJECT']")
        self.assertEqual(p.explain("192.0.2.80")["policy"], "DIRECT")
        self.assertEqual(p.explain("2001:db8::4321")["policy"], "DIRECT")
        self.assertEqual(p.explain("198.51.100.9")["policy"], "REJECT")
        self.assertEqual(p.explain("a.example")["status"], "undetermined")

    def test_provider_is_uncertain_and_never_fetched(self):
        p = self.profile("""rule-providers:
  offline-rules: {type: http, url: 'https://provider.invalid/private-secret'}
rules:
  - DOMAIN,allowed.example,DIRECT
  - RULE-SET,offline-rules,REJECT
  - MATCH,DIRECT
""")
        self.assertEqual(p.explain("allowed.example")["policy"], "DIRECT")
        a = p.explain("other.example")
        self.assertEqual(a["status"], "undetermined")
        self.assertEqual(a["candidate"]["policy"], "DIRECT")
        cmd = run("explain", self.config, "other.example", "--json", "--require-known")
        self.assertEqual(cmd.returncode, 4, cmd.stderr)
        self.assertNotIn("private-secret", cmd.stdout + cmd.stderr)

    def test_non_rule_mode_is_not_static(self):
        p = self.profile("mode: global\nrules: ['MATCH,DIRECT']")
        self.assertEqual(p.explain("example.com")["reason"], "not_rule_mode")

    def test_pass_does_not_shadow(self):
        p = self.profile("rules: ['DOMAIN-SUFFIX,e.test,PASS', 'DOMAIN,e.test,PASS-RULE', 'MATCH,PASS', 'DOMAIN,e.test,DIRECT', 'MATCH,REJECT']")
        self.assertEqual(p.explain("e.test")["policy"], "DIRECT")
        self.assertEqual(p.explain("some.e.test")["policy"], "REJECT")
        self.assertFalse(p.findings)

    def test_only_rule_positions_in_finding(self):
        p = self.profile("rules: ['DOMAIN-SUFFIX,e.test,DIRECT', 'DOMAIN,x.e.test,REJECT','DOMAIN,x.e.test,DIRECT','MATCH,REJECT','DOMAIN,y.test,DIRECT']")
        self.assertEqual([(f["code"], f["rule"]) for f in p.findings], [
            ("domain_covered_by_earlier_suffix", 2), ("duplicate_rule", 3),
            ("domain_covered_by_earlier_suffix", 3), ("after_match", 5)
        ])

    def test_group_cycle_and_missing_references(self):
        self.put("""proxy-groups:
  - {name: A, proxies: [B], use: [unknown]}
  - {name: B, proxies: [A, unknown]}
  - {name: GLOBAL, proxies: [DIRECT]}
rules: ['RULE-SET,missing,DIRECT', 'MATCH,invalid']
""")
        r = run("check", self.config, "--json")
        self.assertEqual(r.returncode, 1)
        codes = [f["code"] for f in json.loads(r.stdout)["findings"]]
        for code in ("unknown_group_member", "unknown_proxy_provider", "unknown_rule_provider",
                     "unknown_rule_policy", "group_depends_on_cycle"):
            self.assertIn(code, codes)
        self.assertNotIn("duplicate_or_reserved_group", codes)

    def test_node_names_hidden_by_default_but_diff_still_detects_changes(self):
        base = "proxies: [{name: hidden-label, server: local-secret, password: other-secret}]\nrules: ['MATCH,hidden-label']"
        p = self.profile(base)
        self.assertNotIn("policy", p.explain("api.example"))
        self.assertEqual(p.explain("api.example", reveal=True)["policy"], "hidden-label")
        r = run("explain", self.config, "api.example", "--json")
        self.assertEqual(r.returncode, 0)
        for secret in ("hidden-label", "local-secret", "other-secret"):
            self.assertNotIn(secret, r.stdout + r.stderr)
        right = self.config.with_name("right.yaml")
        right.write_text(base.replace("hidden-label", "other-label"), encoding="utf-8")
        r = run("diff", self.config, right, "api.example", "--json")
        self.assertEqual(r.returncode, 3)
        self.assertNotIn("other-label", r.stdout + r.stderr)

    def test_duplicate_keys_and_invalid_yaml_never_print_literal(self):
        for fixture in ("rules: []\nrules: []", "secret: https://secret.invalid/[\n  : :"):
            with self.subTest(fixture=fixture):
                r = run("check", self.put(fixture))
                self.assertEqual(r.returncode, 2)
                self.assertNotIn("secret.invalid", r.stdout + r.stderr)

    def test_safe_input_limits_and_anchors(self):
        p = self.profile("a: &direct DIRECT\nproxy-groups: [{name: Test, proxies: [*direct]}]\nrules: ['MATCH,Test']")
        self.assertEqual(p.explain("api.example")["policy"], "Test")
        for fixture in (
            "base: &base {hi: okay}\nitem: {<<: *base}\nrules: ['MATCH,DIRECT']",
            "a: " + "[" * 49 + "x" + "]" * 49,
            "x" * (4 * 1024 * 1024 + 1),
        ):
            with self.assertRaises(Invalid):
                load_config(self.put(fixture))

    def test_query_only_reject_urls_and_leaves_config_unchanged(self):
        p = self.put("rules: ['MATCH,DIRECT']")
        before = p.read_bytes()
        proc = run("explain", p, "https://example.org/path")
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(p.read_bytes(), before)

    def test_schema_holds_on_unknown_logic_and_only_emits_candidates(self):
        p = self.profile("rules: ['AND,((DOMAIN,x.example),(NETWORK,TCP)),REJECT', 'MATCH,DIRECT']")
        self.assertEqual(p.explain("x.example")["first_uncertain_rule"], {"rule": 1, "type": "AND"})
        self.assertEqual(p.explain("x.example")["candidate"]["policy"], "DIRECT")

    def test_verify_fixtures_as_a_regression_gate(self):
        assertions = ("search.example=Asia-Example", "api.finance.example=DIRECT", "--json")
        for fixture, code, statuses in (
            ("before.yaml", 0, ["pass", "pass"]),
            ("after.yaml", 3, ["mismatch", "pass"]),
        ):
            with self.subTest(fixture=fixture):
                result = run("verify", ROOT / "examples" / fixture, *assertions)
                self.assertEqual(result.returncode, code, result.stderr)
                data = json.loads(result.stdout)
                self.assertEqual(data["schema_version"], 1)
                self.assertEqual([row["result"] for row in data["routes"]], statuses)

    def test_verify_cannot_pass_on_a_later_candidate(self):
        config = self.put("""rule-providers: {remote: {type: http, url: 'https://provider.invalid'}}
rules: ['DOMAIN,known.example,REJECT', 'RULE-SET,remote,REJECT', 'MATCH,DIRECT']
""")
        unclear = run("verify", config, "api.example=DIRECT", "--json")
        self.assertEqual(unclear.returncode, 4, unclear.stderr)
        row = json.loads(unclear.stdout)["routes"][0]
        self.assertEqual(row["result"], "undetermined")
        self.assertEqual(row["actual"]["candidate"]["policy"], "DIRECT")
        mismatch = run("verify", config, "api.example=DIRECT", "known.example=DIRECT")
        self.assertEqual(mismatch.returncode, 3, mismatch.stderr)

    def test_verify_validates_assertions_and_preserves_structural_errors(self):
        config = self.put("rules: ['MATCH,DOES-NOT-EXIST']")
        for assertion in ("example.org", "example.org=", "https://secret.invalid/path=DIRECT"):
            with self.subTest(assertion=assertion):
                invalid = run("verify", config, assertion)
                self.assertEqual(invalid.returncode, 2, invalid.stderr)
                self.assertNotIn("secret.invalid", invalid.stderr)
        structural = run("verify", config, "example.org=DIRECT")
        self.assertEqual(structural.returncode, 1, structural.stderr)

    def test_verify_direct_node_labels_require_opt_in(self):
        config = self.put("proxies: [{name: private-node, server: a-secret.invalid}]\nrules: ['MATCH,private-node']")
        result = run("verify", config, "api.example=private-node", "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("private-node", result.stdout + result.stderr)
        self.assertNotIn("a-secret.invalid", result.stdout + result.stderr)
        reveal = run("verify", config, "api.example=private-node", "--show-node-names", "--json")
        self.assertEqual(reveal.returncode, 0, reveal.stderr)
        self.assertIn("private-node", reveal.stdout)

    def test_diff_redacts_node_from_undetermined_candidate(self):
        config = self.put("""proxies: [{name: private-node}]
rules: ['GEOIP,XX,DIRECT', 'MATCH,private-node']
""")
        result = run("diff", config, config, "api.example", "--require-known", "--json")
        self.assertEqual(result.returncode, 4, result.stderr)
        self.assertNotIn("private-node", result.stdout + result.stderr)
        self.assertEqual(json.loads(result.stdout)["routes"][0]["before"]["candidate"]["policy_type"],
                         "node")
