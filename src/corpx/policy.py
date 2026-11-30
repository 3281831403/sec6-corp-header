"""Cross-Origin-Resource-Policy decisions for embedded resources.

The module reads CORP and CORP report-only response headers, turns them into
one policy decision for a given requester relation, and aggregates decisions
over a batch of resources.
"""

from __future__ import annotations

from collections.abc import Mapping

POLICY_HEADER = "cross-origin-resource-policy"
REPORT_HEADER = "cross-origin-resource-policy-report-only"

VALUES = ("same-origin", "same-site", "cross-origin")
RELATIONS = ("same-origin", "same-site", "cross-site")

CODE_BLOCKED = "corp-blocked"
CODE_DUPLICATE = "policy-duplicate"
CODE_INVALID = "policy-invalid"
CODE_CONFLICT = "policy-conflict"


def _values(headers):
    if headers is None:
        return {}
    if isinstance(headers, Mapping):
        entries = list(headers.items())
    elif isinstance(headers, (list, tuple)):
        entries = []
        for line in headers:
            if isinstance(line, str):
                if ":" not in line:
                    raise ValueError("invalid header")
                name, _, value = line.partition(":")
                entries.append((name, value))
            elif isinstance(line, (list, tuple)) and len(line) == 2:
                entries.append((line[0], line[1]))
            else:
                raise ValueError("invalid header")
    else:
        raise ValueError("invalid header")
    found = {}
    for name, value in entries:
        if not isinstance(name, str) or not isinstance(value, str):
            raise ValueError("invalid header")
        key = name.strip().lower()
        if key not in (POLICY_HEADER, REPORT_HEADER):
            continue
        found.setdefault(key, []).append(value)
    return found


def parse_policy(headers):
    """Return the effective policy value, its source and its codes."""
    found = _values(headers)
    enforce = found.get(POLICY_HEADER, [])
    report = found.get(REPORT_HEADER, [])
    codes = []
    if enforce and report:
        codes.append(CODE_CONFLICT)
    if len(enforce) > 1 or len(report) > 1:
        codes.append(CODE_DUPLICATE)
        source = "enforce" if enforce else "report"
        return {"value": None, "source": source, "codes": sorted(set(codes))}
    raw = enforce or report
    source = "enforce" if enforce else ("report" if report else None)
    if not raw:
        return {"value": None, "source": None, "codes": sorted(set(codes))}
    token = raw[0].strip().lower()
    if token not in VALUES:
        codes.append(CODE_INVALID)
        return {"value": None, "source": source, "codes": sorted(set(codes))}
    return {"value": token, "source": source, "codes": sorted(set(codes))}


def relation_allowed(policy, relation):
    """Return whether *policy* permits the given requester *relation*."""
    if policy not in VALUES:
        raise ValueError("invalid policy")
    if relation not in RELATIONS:
        raise ValueError("invalid relation")
    if policy == "cross-origin":
        return True
    if policy == "same-site":
        return relation in ("same-origin", "same-site")
    return relation == "same-origin"


def decide(headers, relation):
    """Return the allowed flag and the codes for one resource load."""
    if relation not in RELATIONS:
        raise ValueError("invalid relation")
    parsed = parse_policy(headers)
    codes = list(parsed["codes"])
    if parsed["value"] is None:
        if parsed["source"] is None:
            return {"allowed": True, "codes": sorted(set(codes))}
        blocked = parsed["source"] == "enforce"
        return {"allowed": not blocked, "codes": sorted(set(codes))}
    ok = relation_allowed(parsed["value"], relation)
    if not ok:
        codes.append(CODE_BLOCKED)
    blocked = (not ok) and parsed["source"] == "enforce"
    return {"allowed": not blocked, "codes": sorted(set(codes))}


def batch(entries):
    """Aggregate decisions for a batch of resources."""
    allowed = 0
    blocked = 0
    reported = 0
    codes = []
    for entry in entries or ():
        if not isinstance(entry, Mapping) or "headers" not in entry or "relation" not in entry:
            raise ValueError("invalid entry")
        result = decide(entry["headers"], entry["relation"])
        if result["allowed"]:
            allowed += 1
        else:
            blocked += 1
        if parse_policy(entry["headers"])["source"] == "report" and result["codes"]:
            reported += 1
        for code in result["codes"]:
            if code not in codes:
                codes.append(code)
    return {"allowed": allowed, "blocked": blocked, "reported": reported, "codes": sorted(codes)}