"""Offline, read-only policy audit; never load providers, resolve DNS or connect."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys

import yaml


MAX_BYTES = 4 * 1024 * 1024
MAX_RULES = 50000
MAX_GROUPS = 1000
MAX_TARGETS = 128
BUILTINS = frozenset({"DIRECT", "REJECT", "REJECT-DROP", "PASS", "PASS-RULE", "COMPATIBLE", "GLOBAL"})
PASS_POLICIES = frozenset({"PASS", "PASS-RULE"})
DOMAIN_RULES = frozenset({"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD"})
CIDR_RULES = frozenset({"IP-CIDR", "IP-CIDR6"})
SIMPLE = DOMAIN_RULES | CIDR_RULES | {"MATCH"}
RULE_TYPE = re.compile(r"[A-Z][A-Z0-9-]{0,31}\Z")
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


class Invalid(ValueError):
    """An intentionally short, log-safe input error."""


class StrictYaml(yaml.SafeLoader):
    """Reject duplicate mapping keys and bound parser nesting and aliases."""

    def __init__(self, stream):
        super().__init__(stream)
        self.depth = 0
        self.aliases = 0

    def compose_node(self, parent, index):
        self.depth += 1
        try:
            if self.check_event(yaml.AliasEvent):
                self.aliases += 1
            if self.depth > 48 or self.aliases > 256:
                raise Invalid("YAML nesting or alias limit exceeded")
            return super().compose_node(parent, index)
        finally:
            self.depth -= 1

    def construct_mapping(self, node, deep=False):
        keys = set()
        for key_node, _ in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                raise Invalid("YAML merge keys are not supported; expand << locally")
            key = self.construct_object(key_node, deep=False)
            if not isinstance(key, (str, int, float, bool, type(None))):
                raise Invalid("unsupported YAML mapping key")
            if key in keys:
                raise Invalid("duplicate YAML mapping key")
            keys.add(key)
        return super().construct_mapping(node, deep=deep)


def read_local(path: Path, limit: int, label: str):
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            raise Invalid(f"expected a regular, non-symlink {label} file")
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(path, flags), "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                raise Invalid(f"expected a regular {label} file")
            raw = f.read(limit + 1)
    except OSError as exc:
        raise Invalid(f"could not open {label} file") from exc
    if len(raw) > limit:
        raise Invalid(f"{label} exceeds {limit // (1024 * 1024)} MiB")
    return raw


def load_config(path: Path):
    raw = read_local(path, MAX_BYTES, "YAML")
    try:
        result = yaml.load(raw.decode("utf-8-sig"), Loader=StrictYaml)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        loc = f" near YAML line {mark.line + 1}" if mark else ""
        raise Invalid("malformed or unsupported YAML" + loc) from exc
    except (UnicodeError, RecursionError) as exc:
        raise Invalid("could not decode YAML safely") from exc
    if not isinstance(result, dict):
        raise Invalid("expected a config mapping")
    return result


def name(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 120:
        raise Invalid("invalid entry name")
    if value != value.strip() or not all(char.isprintable() and char != "," for char in value):
        raise Invalid("invalid entry name")
    return value


def mapping(obj):
    if not isinstance(obj, dict):
        raise Invalid("expected a mapping")
    return obj


def array(obj, maximum=MAX_RULES):
    if not isinstance(obj, list) or len(obj) > maximum:
        raise Invalid("expected a list within the entry limit")
    return obj


def hostname(value):
    try:
        out = value.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise Invalid("invalid domain name") from exc
    if not 1 <= len(out) <= 253 or not all(LABEL.fullmatch(p) for p in out.split(".")):
        raise Invalid("invalid domain name")
    return out


def endpoint(value):
    try:
        if "%" in value:
            raise ValueError
        return ipaddress.ip_address(value)
    except ValueError:
        return hostname(value)


def expectation(value):
    target, separator, policy = value.partition("=")
    if not separator:
        raise Invalid("expected TARGET=POLICY for each verification")
    endpoint(target)
    return target, name(policy)


def display_route(result, reveal):
    """Remove direct node labels from both confirmed and tentative results."""
    output = result.copy()
    if not reveal and output.get("policy_type") == "node":
        output.pop("policy", None)
    if "candidate" in output:
        output["candidate"] = display_route(output["candidate"], reveal)
    return output


@dataclass(frozen=True)
class Rule:
    index: int
    kind: str
    value: object = None
    policy: str | None = None


def parse_rule(line, index):
    if not isinstance(line, str) or len(line) > 8192:
        raise Invalid(f"invalid rule at rules[{index}]")
    parts = [p.strip() for p in line.split(",")]
    kind = parts[0].upper()
    if not RULE_TYPE.fullmatch(kind):
        raise Invalid(f"invalid rule type at rules[{index}]")
    # Keep unsupported runtime rules opaque, not bogus pass-through decisions.
    if kind not in SIMPLE | {"RULE-SET"}:
        return Rule(index, kind)
    expected = 2 if kind == "MATCH" else 3
    allowed_flag = kind in CIDR_RULES | {"RULE-SET"}
    if len(parts) != expected and not (allowed_flag and len(parts) == 4 and parts[-1] == "no-resolve"):
        raise Invalid(f"unsupported fields at rules[{index}]")
    policy = name(parts[expected - 1])
    if kind == "MATCH":
        return Rule(index, kind, None, policy)
    val = parts[1]
    if kind in {"DOMAIN", "DOMAIN-SUFFIX"}:
        val = hostname(val)
    elif kind == "DOMAIN-KEYWORD":
        if not val or not val.isascii() or not all(c in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_" for c in val):
            raise Invalid(f"unsupported domain keyword at rules[{index}]")
        val = val.lower()
    elif kind in CIDR_RULES:
        try:
            val = ipaddress.ip_network(val, strict=False)
        except ValueError as exc:
            raise Invalid(f"invalid network at rules[{index}]") from exc
        if val.version != (6 if kind == "IP-CIDR6" else 4):
            raise Invalid(f"network family differs at rules[{index}]")
    else:
        val = name(val)
    return Rule(index, kind, val, policy)


class Profile:
    def __init__(self, data):
        self.operation = data.get("mode", "rule")
        if self.operation not in ("rule", "direct", "global"):
            raise Invalid("unsupported operating mode")
        self.nodes = set()
        self.groups = {}
        self.providers = {name(k) for k in mapping(data.get("proxy-providers", {}))}
        self.ruleset_definitions = mapping(data.get("rule-providers", {}))
        self.rulesets = {name(k) for k in self.ruleset_definitions}
        self.findings = []
        for entry in array(data.get("proxies", [])):
            label = name(mapping(entry).get("name"))
            if label in self.nodes or label in BUILTINS:
                self.issue("error", "duplicate_or_reserved_proxy")
            self.nodes.add(label)
        for index, entry in enumerate(array(data.get("proxy-groups", []), MAX_GROUPS), 1):
            row = mapping(entry)
            label = name(row.get("name"))
            if label in BUILTINS - {"GLOBAL"} or label in self.nodes or label in self.groups:
                self.issue("error", "duplicate_or_reserved_group", group=index)
                continue
            fixed = [name(x) for x in array(row.get("proxies", []))]
            uses = [name(x) for x in array(row.get("use", []))]
            self.groups[label] = (index, fixed, uses)
        self.rules = [parse_rule(row, i) for i, row in enumerate(array(data.get("rules", [])), 1)]
        self.audit()
        if self.operation != "rule":
            self.issue("notice", "rules_bypassed_by_operating_mode")

    def issue(self, severity, code, **where):
        self.findings.append({"severity": severity, "code": code, **where})

    def known(self, target):
        return target in BUILTINS or target in self.groups or target in self.nodes

    def audit(self):
        edges = {group: {dep for dep in fixed if dep in self.groups}
                 for group, (_, fixed, _) in self.groups.items()}
        for index, fixed, uses in self.groups.values():
            if any(not self.known(dep) for dep in fixed):
                self.issue("error", "unknown_group_member", group=index)
            if any(dep not in self.providers for dep in uses):
                self.issue("error", "unknown_proxy_provider", group=index)
        # Kahn elimination; remaining graph nodes participate in or depend on a cycle.
        parents = {g: set() for g in edges}
        for group, deps in edges.items():
            for dep in deps:
                parents[dep].add(group)
        queue = [g for g, deps in edges.items() if not deps]
        while queue:
            g = queue.pop()
            for parent in parents[g]:
                edges[parent].remove(g)
                if not edges[parent]:
                    queue.append(parent)
        for g, deps in edges.items():
            if deps:
                self.issue("error", "group_depends_on_cycle", group=self.groups[g][0])
        seen = {}
        suffixes = {}
        fallback = None
        opaque = 0
        for r in self.rules:
            if r.policy and not self.known(r.policy):
                self.issue("error", "unknown_rule_policy", rule=r.index)
            if r.kind == "RULE-SET" and r.value not in self.rulesets:
                self.issue("error", "unknown_rule_provider", rule=r.index)
            if r.kind not in SIMPLE:
                opaque += 1
            if fallback is not None:
                self.issue("warning", "after_match", rule=r.index, earlier=fallback)
            elif r.kind == "MATCH" and r.policy not in PASS_POLICIES:
                fallback = r.index
            if r.kind in DOMAIN_RULES | CIDR_RULES and r.policy not in PASS_POLICIES:
                key = (r.kind, r.value)
                prior = seen.setdefault(key, r.index)
                if prior != r.index:
                    self.issue("warning", "duplicate_rule", rule=r.index, earlier=prior)
            if r.kind in {"DOMAIN", "DOMAIN-SUFFIX"} and r.policy not in PASS_POLICIES:
                tokens = r.value.split(".")
                prior = min((suffixes.get(".".join(tokens[i:]), MAX_RULES + 1)
                             for i in range(len(tokens))), default=MAX_RULES + 1)
                if prior <= MAX_RULES and prior != seen[(r.kind, r.value)]:
                    self.issue("warning", "domain_covered_by_earlier_suffix", rule=r.index, earlier=prior)
                if r.kind == "DOMAIN-SUFFIX":
                    suffixes.setdefault(r.value, r.index)
        if not self.rules:
            self.issue("error", "no_rules")
        if fallback is None:
            self.issue("warning", "no_match_fallback")
        if opaque:
            self.issue("notice", "runtime_or_provider_rules_not_evaluated", count=opaque)

    def explain(self, raw, *, reveal=False, domain_providers=None):
        dest = endpoint(raw)
        if self.operation != "rule":
            return {"status": "undetermined", "reason": "not_rule_mode"}
        is_ip = not isinstance(dest, str)
        unknown = None
        domain_providers = domain_providers or {}
        for r in self.rules:
            if r.policy in PASS_POLICIES:
                continue
            match = False
            if r.kind == "MATCH":
                match = True
            elif r.kind == "DOMAIN":
                match = not is_ip and dest == r.value
            elif r.kind == "DOMAIN-SUFFIX":
                match = not is_ip and (dest == r.value or dest.endswith("." + r.value))
            elif r.kind == "DOMAIN-KEYWORD":
                match = not is_ip and r.value in dest
            elif r.kind in CIDR_RULES and is_ip:
                match = dest in r.value
            elif r.kind == "RULE-SET" and r.value in domain_providers:
                match = not is_ip and domain_providers[r.value](dest)
            elif unknown is None:
                unknown = {"rule": r.index, "type": r.kind}
            if not match:
                continue
            policy_type = ("group" if r.policy in self.groups else "builtin" if r.policy in BUILTINS
                           else "node" if r.policy in self.nodes else "unknown")
            candidate = {"rule": r.index, "type": r.kind, "policy_type": policy_type}
            if policy_type in {"builtin", "group"} or (reveal and policy_type == "node"):
                candidate["policy"] = r.policy
            if unknown:
                return {"status": "undetermined", "first_uncertain_rule": unknown,
                        "candidate": candidate}
            if policy_type == "unknown":
                return {"status": "invalid", "candidate": candidate}
            return {"status": "static_match", **candidate}
        return {"status": "undetermined", "first_uncertain_rule": unknown} if unknown else {"status": "no_match"}


def main(argv=None):
    from . import simulate

    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--version", action="version", version="RouteBento 0.1.0")
    sub = parser.add_subparsers(dest="mode", required=True)
    for cmd, paths in (("check", ("config",)), ("explain", ("config",)),
                       ("diff", ("before", "after")), ("verify", ("config",)),
                       ("simulate", ("config",))):
        child = sub.add_parser(cmd, allow_abbrev=False)
        for key in paths:
            child.add_argument(key, type=Path)
        if cmd == "simulate":
            simulate.arguments(child)
        elif cmd != "check":
            child.add_argument("targets", nargs="+", metavar="TARGET=POLICY" if cmd == "verify" else "TARGET")
            if cmd != "verify":
                child.add_argument("--require-known", action="store_true", help="fail on indeterminate routes")
            child.add_argument("--show-node-names", action="store_true", help="opt in to printing node labels")
        child.add_argument("--json", action="store_true", help="output schema-versioned JSON")
    args = parser.parse_args(argv)
    try:
        if args.mode == "diff":
            left, right = Profile(load_config(args.before)), Profile(load_config(args.after))
            profiles = (left, right)
        else:
            profiles = (Profile(load_config(args.config)),)
        payload = {"schema_version": 1, "mode": args.mode}
        all_issues = [p.findings for p in profiles]
        payload["findings"] = all_issues if len(profiles) == 2 else all_issues[0]
        ret = int(any(issue["severity"] == "error" for findings in all_issues for issue in findings))
        if args.mode == "simulate":
            payload.update(simulate.simulate(profiles[0], args))
        elif args.mode != "check":
            if len(args.targets) > MAX_TARGETS:
                raise Invalid("provide at most 128 targets")
            rows = []
            for value in args.targets:
                target, expected = expectation(value) if args.mode == "verify" else (value, None)
                if args.mode == "explain":
                    rows.append({"target": target, **profiles[0].explain(target, reveal=args.show_node_names)})
                elif args.mode == "verify":
                    profile = profiles[0]
                    actual = profile.explain(target, reveal=True)
                    result = ("undetermined" if actual["status"] != "static_match"
                              else "pass" if actual["policy"] == expected else "mismatch")
                    row = {"target": target, "result": result,
                           "actual": display_route(actual, args.show_node_names)}
                    if expected in BUILTINS or expected in profile.groups or args.show_node_names:
                        row["expected_policy"] = expected
                    rows.append(row)
                else:
                    before, after = (p.explain(target, reveal=True) for p in profiles)
                    def signature(result):
                        return tuple(result.get(k) for k in ("status", "policy_type", "policy"))
                    if before["status"] == after["status"] == "static_match":
                        change = "changed" if signature(before) != signature(after) else "same_policy"
                    else:
                        change = "undetermined"
                    if change == "changed" and ret == 0:
                        ret = 3
                    rows.append({"target": target, "change": change,
                                 "before": display_route(before, args.show_node_names),
                                 "after": display_route(after, args.show_node_names)})
            if args.mode == "verify" and ret == 0:
                results = {row["result"] for row in rows}
                ret = 3 if "mismatch" in results else 4 if "undetermined" in results else 0
            if getattr(args, "require_known", False) and ret == 0 and any(
                    row.get("change") == "undetermined" or
                    ("status" in row and row["status"] != "static_match") for row in rows):
                ret = 4
            payload["routes"] = rows
    except (Invalid, RecursionError) as err:
        print(f"RouteBento: {str(err) if isinstance(err, Invalid) else 'config too deeply nested'}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(payload, ensure_ascii=True, indent=2))
    else:
        print("RouteBento | offline static analysis")
        scopes = ("before", "after") if args.mode == "diff" else ("config",)
        for scope, findings in zip(scopes, all_issues):
            print(f"{scope}: {len(findings)} finding(s)")
            for finding in findings:
                print("  " + " ".join(f"{key}={value}" for key, value in finding.items()))
        if args.mode == "simulate":
            summary = payload["summary"]
            print(f"page {payload['capture']['page']}/{payload['capture']['page_count']}: "
                  f"{summary['requests']} request(s), {summary['hosts']} host(s), "
                  f"{summary['distinct_confirmed_policies']} confirmed policy label(s)")
            print(f"comparison: {payload['basis']}; "
                  + ", ".join(f"{k}={v}" for k, v in summary["requests_by_comparison"].items()))
        for row in payload.get("routes", []):
            print(json.dumps(row, ensure_ascii=True))
    return ret
