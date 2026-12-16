"""Group captured browser requests and replay the static routing decision offline."""
from collections import Counter
import json
from pathlib import Path
from urllib.parse import urlsplit

from .cli import (BUILTINS, MAX_RULES, PASS_POLICIES, Invalid, array, display_route,
                  endpoint, hostname, load_config, name, read_local)

MAX_HAR_BYTES = 32 * 1024 * 1024
MAX_ENTRIES = 20000
MAX_HOSTS = 256
ACCEPTED_SCHEMES = {"http", "https", "ws", "wss"}


def arguments(parser):
    parser.add_argument("trace", type=Path, metavar="CAPTURE.har")
    parser.add_argument("--page", type=int, metavar="N",
                        help="page number in first-request order; required for multiple pages")
    parser.add_argument("--anchor", metavar="HOST",
                        help="main host; otherwise use first captured Document request")
    parser.add_argument("--target-policy", metavar="POLICY",
                        help="explicit intended policy; enables review-only exact-domain suggestions")
    parser.add_argument("--allow-split", action="append", default=[], metavar="HOST",
                        help="intentional exception for an exact host; repeatable")
    parser.add_argument("--domain-provider", action="append", default=[], metavar="NAME=FILE",
                        help="explicit local YAML snapshot of a domain rule provider; repeatable")
    parser.add_argument("--show-node-names", action="store_true",
                        help="opt in to printing direct node labels")


def capture_target(value):
    if (not isinstance(value, str) or not value or len(value) > 32768
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        return None
    try:
        url = urlsplit(value)
        host = url.hostname
        if url.scheme not in ACCEPTED_SCHEMES or not host or url.username is not None or "%" in host:
            return None
        _ = url.port  # Reject malformed or out-of-range ports; never store them.
        return str(endpoint(host))
    except (Invalid, ValueError):
        return None


def load_trace(path, requested_page):
    try:
        data = json.loads(read_local(path, MAX_HAR_BYTES, "HAR").decode("utf-8-sig"))
    except (ValueError, RecursionError) as exc:
        if isinstance(exc, Invalid):
            raise
        raise Invalid("malformed HAR JSON") from exc
    log = data.get("log") if isinstance(data, dict) else None
    entries = log.get("entries") if isinstance(log, dict) else None
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_ENTRIES:
        raise Invalid("HAR log.entries must contain between 1 and 20000 requests")
    pages = {}
    ignored = 0
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("request"), dict):
            ignored += 1
            continue
        host = capture_target(entry["request"].get("url"))
        if host is None:
            ignored += 1
            continue
        key = entry.get("pageref")
        if not isinstance(key, str) or not key:
            key = None
        resource_type = entry.get("_resourceType")
        document = isinstance(resource_type, str) and resource_type.lower() == "document"
        pages.setdefault(key, []).append((host, document))
    if not pages:
        raise Invalid("HAR contains no usable HTTP(S) or WebSocket requests")
    count = len(pages)
    if requested_page is None and count > 1:
        raise Invalid(f"HAR contains {count} request groups; select --page 1 through {count}")
    page = 1 if requested_page is None else requested_page
    if not 1 <= page <= count:
        raise Invalid(f"--page must be between 1 and {count}")
    return list(pages.values())[page - 1], page, count, ignored


def route_signature(result):
    return result.get("policy_type"), result.get("policy")


def domain_matcher(entries):
    exact, suffix = set(), set()
    for pattern in entries:
        if not isinstance(pattern, str):
            raise Invalid("invalid local domain provider entry")
        try:
            if pattern.startswith("+."):
                suffix.add(hostname(pattern[2:]))
            else:
                exact.add(hostname(pattern))
        except Invalid as exc:
            raise Invalid("local domain provider supports only exact names and +.suffix") from exc

    def matches(host):
        parts = host.split(".")
        return host in exact or any(".".join(parts[i:]) in suffix for i in range(len(parts)))
    return matches


def provider_snapshots(profile, specs):
    if len(specs) > 16:
        raise Invalid("provide at most 16 local domain snapshots")
    providers = {}
    for spec in specs:
        key, separator, path = spec.partition("=")
        definition = profile.ruleset_definitions.get(key)
        if (not separator or not path or key in providers or not isinstance(definition, dict)
                or definition.get("behavior") != "domain" or definition.get("format", "yaml") != "yaml"):
            raise Invalid("--domain-provider requires a unique YAML domain provider declared in the config")
        # Never follow a provider URL or its configured cache path implicitly.
        data = load_config(Path(path))
        providers[key] = domain_matcher(array(data.get("payload")))
    return providers


def diagnosis(profile, host, route, desired, exact_rules):
    if route["status"] != "static_match":
        if route.get("first_uncertain_rule"):
            return "runtime_rule_unresolved", {"action": "verify_runtime_rule", **route["first_uncertain_rule"]}
        return "route_unconfirmed", {"action": "check_configuration_or_rule_mode"}
    if route["policy"] in {"REJECT", "REJECT-DROP"}:
        return "blocked_by_policy", {"action": "review_block_before_changing"}
    index = route["rule"]
    if not isinstance(endpoint(host), str):
        return "ip_route_differs", {"action": "review_ip_rule", "rule": index}
    if route["type"] == "DOMAIN":
        return "explicit_rule_differs", {"action": "review_existing_domain_rule", "rule": index}
    if route["type"] == "MATCH":
        reason = "fell_through_to_match"
    elif route["type"] in {"DOMAIN-SUFFIX", "DOMAIN-KEYWORD"}:
        reason = "broader_domain_rule_matched"
    else:
        reason = "other_rule_matched"
    # No proposed mutation from a merely observed difference. The intended policy
    # is explicit; an operator may still want the current route for a shared host.
    advice = {"action": "confirm_intent_and_review_rule", "rule": index}
    if desired is None:
        return reason, advice
    later = exact_rules.get(host)
    if later is not None and later.index > index and later.policy == desired:
        return "intended_exact_rule_shadowed", {
            "action": "review_moving_existing_exact_rule", "rule": later.index, "before_rule": index,
        }
    if later is not None or len(profile.rules) >= MAX_RULES:
        return reason, advice
    return reason, {
        "action": "consider_exact_rule", "before_rule": index, "rule_text": f"DOMAIN,{host},{desired}",
        "scope": "all_requests_to_host",
    }


def simulate(profile, options):
    requests, page, page_count, ignored = load_trace(options.trace, options.page)
    counts = Counter(host for host, _ in requests)
    if len(counts) > MAX_HOSTS:
        raise Invalid("select a capture with at most 256 distinct hosts")
    anchor = (str(endpoint(options.anchor)) if options.anchor is not None else
              next((host for host, document in requests if document), None))
    if anchor is not None and anchor not in counts:
        raise Invalid("--anchor must be a host in the selected capture")
    allowed = {str(endpoint(host)) for host in options.allow_split}
    if allowed - counts.keys():
        raise Invalid("--allow-split must reference hosts in the selected capture")
    desired = name(options.target_policy) if options.target_policy is not None else None
    # Restrict rule suggestions to explicit non-blocking built-ins or named groups.
    if desired is not None and not (desired in profile.groups or desired == "DIRECT"):
        raise Invalid("--target-policy must be DIRECT or a configured group")
    if desired in PASS_POLICIES or desired in BUILTINS - {"DIRECT"}:
        raise Invalid("--target-policy cannot be a special built-in policy")
    providers = provider_snapshots(profile, options.domain_provider)
    routes = {host: profile.explain(host, reveal=True, domain_providers=providers) for host in counts}
    baseline = routes.get(anchor)
    baseline_signature = (route_signature(baseline)
                          if baseline is not None and baseline["status"] == "static_match" else None)
    expected = (("group" if desired in profile.groups else "builtin", desired)
                if desired is not None else baseline_signature)
    exact_rules = {}
    for rule in profile.rules:
        if rule.kind == "DOMAIN" and rule.policy not in PASS_POLICIES:
            exact_rules.setdefault(rule.value, rule)
    rows = []
    tally = Counter()
    distinct = set()
    for host, count in counts.items():
        route = routes[host]
        row = {"host": host, "requests": count, "route": display_route(route, options.show_node_names)}
        if route["status"] != "static_match":
            row["comparison"] = "undetermined"
            row["reason"], row["suggestion"] = diagnosis(profile, host, route, desired, exact_rules)
        else:
            signature = route_signature(route)
            distinct.add(signature)
            if host in allowed:
                row["comparison"] = "allowed_split"
            elif expected is None:
                row["comparison"] = "no_baseline"
            elif signature == expected:
                row["comparison"] = "same_policy"
            else:
                row["comparison"] = "different_policy"
                row["reason"], row["suggestion"] = diagnosis(profile, host, route, desired, exact_rules)
        tally[row["comparison"]] += count
        rows.append(row)
    return {
        "capture": {"page": page, "page_count": page_count, "anchor": anchor, "ignored_entries": ignored},
        "local_domain_providers": len(providers),
        "basis": "explicit_target" if desired is not None else "anchor" if expected else "no_baseline",
        "target_policy": desired,
        "summary": {"hosts": len(rows), "requests": len(requests),
                    "distinct_confirmed_policies": len(distinct),
                    "requests_by_comparison": dict(tally)},
        "routes": rows,
    }
