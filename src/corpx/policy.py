"""Cross-Origin-Resource-Policy decisions for embedded resources.

The module reads CORP and CORP report-only response headers, turns them into
one policy decision for a given requester relation, and aggregates decisions
over a batch of resources.

Contract summary
----------------
* Header names are matched case-insensitively; policy values are stripped of
  surrounding whitespace and folded to lower case.
* A policy value is one of ``same-origin``, ``same-site`` or ``cross-origin``.
  An unknown value yields ``policy-invalid`` and invalidates the policy.  A
  header repeated under the same name yields ``policy-duplicate`` and likewise
  invalidates the policy.
* An invalid enforced policy rejects the load; an invalid report-only policy
  is only reported.  A report-only policy never blocks, and when only the
  report header is present a violation is merely appended to the code list.
* When both headers are present the result carries ``policy-conflict``; the
  enforced header wins and its outcome supplies the remaining codes.
* ``cross-origin`` allows every relation, ``same-site`` allows same-origin and
  same-site, and ``same-origin`` allows only same-origin.  A denied relation
  adds ``corp-blocked``.
* With no policy header at all nothing is enforced: every load is allowed and
  no code is produced.
* Codes are de-duplicated and sorted; batches count allowed, blocked and
  report-only decisions separately.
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


def _strings(value):
    """Return the header values carried by one mapping value.

    A single string is one value; a list or tuple holds several values of the
    same header, which is how repeated headers commonly arrive from HTTP
    libraries. ``None`` carries no value at all.
    """
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        values = []
        for item in value:
            if item is None:
                continue
            if not isinstance(item, str):
                raise ValueError("invalid header")
            values.append(item)
        return values
    raise ValueError("invalid header")


def _values(headers):
    """Collect policy header values keyed by lower-case header name."""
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
        if not isinstance(name, str):
            raise ValueError("invalid header")
        key = name.strip().lower()
        if not key:
            raise ValueError("invalid header")
        # Validate every value, not just the policy headers, so a malformed
        # header never passes silently.
        values = _strings(value)
        if key in (POLICY_HEADER, REPORT_HEADER):
            found.setdefault(key, []).extend(values)
    return found


def _effective_value(values, codes):
    """Normalize one header's values, recording why it is unusable."""
    if not values:
        # A present but empty header cannot declare a usable policy.
        codes.append(CODE_INVALID)
        return None
    if len(values) > 1:
        # The same policy header occurred more than once.
        codes.append(CODE_DUPLICATE)
        return None
    token = values[0].strip().lower()
    if token not in VALUES:
        codes.append(CODE_INVALID)
        return None
    return token


def parse_policy(headers):
    """Return the effective policy value, its source and its codes.

    ``source`` is ``"enforce"`` when the enforced header is present (also when
    both headers are present), ``"report"`` when only the report header is
    present, and ``None`` when no policy header was supplied.  An unusable
    policy reports ``value`` as ``None`` together with the explaining codes.
    """
    found = _values(headers)
    enforce = found.get(POLICY_HEADER)
    report = found.get(REPORT_HEADER)
    if enforce is None and report is None:
        return {"value": None, "source": None, "codes": []}

    codes = []
    if enforce is not None and report is not None:
        # Both headers are present; the enforced one prevails and supplies
        # every other code.
        codes.append(CODE_CONFLICT)
        source = "enforce"
        values = enforce
    elif enforce is not None:
        source = "enforce"
        values = enforce
    else:
        source = "report"
        values = report

    value = _effective_value(values, codes)
    return {"value": value, "source": source, "codes": sorted(set(codes))}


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
    codes = set(parsed["codes"])
    if parsed["source"] is None:
        # No policy header: nothing is enforced, nothing is reported.
        return {"allowed": True, "codes": []}
    if parsed["value"] is None:
        # The policy is unusable. It rejects the load only when enforced; a
        # report-only policy still never blocks.
        allowed = parsed["source"] != "enforce"
        return {"allowed": allowed, "codes": sorted(codes)}
    ok = relation_allowed(parsed["value"], relation)
    if not ok:
        codes.add(CODE_BLOCKED)
    # Report-only violations are recorded but never block the load.
    allowed = ok or parsed["source"] == "report"
    return {"allowed": allowed, "codes": sorted(codes)}


def batch(entries):
    """Aggregate decisions for a batch of resources."""
    allowed = 0
    blocked = 0
    reported = 0
    codes = set()
    for entry in entries or ():
        if (
            not isinstance(entry, Mapping)
            or "headers" not in entry
            or "relation" not in entry
        ):
            raise ValueError("invalid entry")
        result = decide(entry["headers"], entry["relation"])
        if result["allowed"]:
            allowed += 1
        else:
            blocked += 1
        # A report-only entry that produced a code was reported, not blocked.
        if (
            parse_policy(entry["headers"])["source"] == "report"
            and result["codes"]
        ):
            reported += 1
        codes.update(result["codes"])
    return {
        "allowed": allowed,
        "blocked": blocked,
        "reported": reported,
        "codes": sorted(codes),
    }
