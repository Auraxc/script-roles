#!/usr/bin/env python3
"""Validate Loon Apple split rulesets in rules/*.list.

Checks:
1. Valid Loon no-policy rule syntax (DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD,
   IP-CIDR, IP-CIDR6, DEST-PORT, AND/OR/NOT).
2. No accidental policy columns (e.g., DIRECT / PROXY) inside .list files.
3. All IP-CIDR / IP-CIDR6 rules are valid CIDRs and carry `no-resolve`.
4. Valid hostname syntax for DOMAIN / DOMAIN-SUFFIX.
5. No duplicate rules within a file or across files.
6. No intra-file suffix redundancy (e.g., DOMAIN,a.b.com alongside DOMAIN-SUFFIX,b.com).
7. No cross-file shadowing where an earlier file's DOMAIN-SUFFIX swallows a later
   file's DOMAIN / DOMAIN-SUFFIX.
8. Explicit verification that 03_Apple_News.list and 05_Apple_AI_Relay.list do not overlap.
"""

from __future__ import annotations

import ipaddress
import pathlib
import re
import sys
from dataclasses import dataclass

ROOT = pathlib.Path(__file__).resolve().parent.parent
RULES_DIR = ROOT / "rules"

HOSTNAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)
FORBIDDEN_POLICIES = {"DIRECT", "PROXY", "REJECT", "REJECT-TINYGIF", "REJECT-DROP"}
SIMPLE_TYPES = {
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "IP-CIDR",
    "IP-CIDR6",
    "DEST-PORT",
}


@dataclass(frozen=True)
class RuleEntry:
    file_name: str
    line_no: int
    raw: str
    rule_type: str
    target: str


def split_top_level(expr: str) -> list[str]:
    """Split a comma-separated expression outside parentheses."""
    parts: list[str] = []
    depth = 0
    buf: list[str] = []
    for ch in expr:
        if ch == "(":
            depth += 1
            buf.append(ch)
        elif ch == ")":
            depth -= 1
            if depth < 0:
                raise ValueError("Unbalanced closing parenthesis")
            buf.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    if depth != 0:
        raise ValueError("Unbalanced opening parenthesis")
    parts.append("".join(buf).strip())
    return parts


def validate_simple_rule(
    rule_type: str, parts: list[str], file_name: str, line_no: int, errors: list[str]
) -> None:
    if len(parts) < 2:
        errors.append(f"{file_name}:{line_no}: missing target in rule: {','.join(parts)}")
        return

    target = parts[1]
    extra = parts[2:]

    for item in extra:
        if item.upper() in FORBIDDEN_POLICIES:
            errors.append(
                f"{file_name}:{line_no}: remote .list file must NOT include policy '{item}'"
            )

    if rule_type in {"DOMAIN", "DOMAIN-SUFFIX"}:
        if extra:
            errors.append(
                f"{file_name}:{line_no}: unexpected extra fields {extra} for {rule_type}"
            )
        if not HOSTNAME_RE.match(target):
            errors.append(
                f"{file_name}:{line_no}: invalid lowercase hostname '{target}'"
            )
    elif rule_type == "DOMAIN-KEYWORD":
        if extra:
            errors.append(
                f"{file_name}:{line_no}: unexpected extra fields {extra} for DOMAIN-KEYWORD"
            )
        if not target or any(ch.isspace() for ch in target):
            errors.append(f"{file_name}:{line_no}: invalid DOMAIN-KEYWORD '{target}'")
    elif rule_type == "IP-CIDR":
        try:
            ipaddress.IPv4Network(target, strict=False)
        except ValueError as exc:
            errors.append(f"{file_name}:{line_no}: invalid IPv4 CIDR '{target}': {exc}")
        if extra != ["no-resolve"]:
            errors.append(
                f"{file_name}:{line_no}: IP-CIDR should end with 'no-resolve' (got {extra})"
            )
    elif rule_type == "IP-CIDR6":
        try:
            ipaddress.IPv6Network(target, strict=False)
        except ValueError as exc:
            errors.append(f"{file_name}:{line_no}: invalid IPv6 CIDR '{target}': {exc}")
        if extra != ["no-resolve"]:
            errors.append(
                f"{file_name}:{line_no}: IP-CIDR6 should end with 'no-resolve' (got {extra})"
            )
    elif rule_type == "DEST-PORT":
        if extra:
            errors.append(
                f"{file_name}:{line_no}: unexpected extra fields {extra} for DEST-PORT"
            )
        if not re.match(r"^(?:(?:>=|<=|>|<)?\d+|\d+-\d+)$", target):
            errors.append(f"{file_name}:{line_no}: invalid DEST-PORT '{target}'")


def validate_logic_rule(
    raw: str, file_name: str, line_no: int, errors: list[str]
) -> None:
    try:
        parts = split_top_level(raw)
    except ValueError as exc:
        errors.append(f"{file_name}:{line_no}: {exc} in '{raw}'")
        return

    if len(parts) != 2:
        errors.append(
            f"{file_name}:{line_no}: logic rule in .list must have 2 top-level parts "
            f"(operator and sub-rule tuple), got {len(parts)}: '{raw}'"
        )
        return

    body = parts[1]
    if not (body.startswith("(") and body.endswith(")")):
        errors.append(f"{file_name}:{line_no}: logic rule sub-rules must be parenthesized: '{raw}'")
        return

    inner = body[1:-1].strip()
    try:
        sub_rules = split_top_level(inner)
    except ValueError as exc:
        errors.append(f"{file_name}:{line_no}: {exc} inside logic rule '{raw}'")
        return

    if len(sub_rules) < 2 and parts[0] in {"AND", "OR"}:
        errors.append(f"{file_name}:{line_no}: {parts[0]} rule needs at least 2 sub-rules")
        return

    for sub in sub_rules:
        if not (sub.startswith("(") and sub.endswith(")")):
            errors.append(f"{file_name}:{line_no}: sub-rule '{sub}' must be wrapped in ()")
            continue
        sub_content = sub[1:-1].strip()
        sub_parts = [p.strip() for p in sub_content.split(",")]
        sub_type = sub_parts[0]
        if sub_type in {"AND", "OR", "NOT"}:
            validate_logic_rule(sub_content, file_name, line_no, errors)
        elif sub_type in SIMPLE_TYPES:
            validate_simple_rule(sub_type, sub_parts, file_name, line_no, errors)
        else:
            errors.append(
                f"{file_name}:{line_no}: unsupported sub-rule type '{sub_type}' in '{raw}'"
            )


def is_subdomain_or_same(domain: str, suffix: str) -> bool:
    return domain == suffix or domain.endswith("." + suffix)


def main() -> int:
    files = sorted(RULES_DIR.glob("*.list"))
    if not files:
        print(f"ERROR: No .list files found in {RULES_DIR}", file=sys.stderr)
        return 1

    errors: list[str] = []
    all_entries: list[RuleEntry] = []
    file_entries: dict[str, list[RuleEntry]] = {}

    for path in files:
        entries: list[RuleEntry] = []
        seen_raw: set[str] = set()
        for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("//"):
                continue

            if stripped in seen_raw:
                errors.append(f"{path.name}:{line_no}: duplicate rule within file: '{stripped}'")
                continue
            seen_raw.add(stripped)

            first_token = stripped.split(",", 1)[0].strip()
            if first_token in {"AND", "OR", "NOT"}:
                validate_logic_rule(stripped, path.name, line_no, errors)
                entry = RuleEntry(path.name, line_no, stripped, first_token, stripped)
            elif first_token in SIMPLE_TYPES:
                parts = [p.strip() for p in stripped.split(",")]
                validate_simple_rule(first_token, parts, path.name, line_no, errors)
                target = parts[1] if len(parts) >= 2 else ""
                entry = RuleEntry(path.name, line_no, stripped, first_token, target)
            else:
                errors.append(f"{path.name}:{line_no}: unsupported rule type '{first_token}'")
                continue

            entries.append(entry)
            all_entries.append(entry)

        file_entries[path.name] = entries

        # Intra-file suffix redundancy check
        suffixes = [e for e in entries if e.rule_type == "DOMAIN-SUFFIX"]
        for e in entries:
            if e.rule_type not in {"DOMAIN", "DOMAIN-SUFFIX"}:
                continue
            for s in suffixes:
                if e == s:
                    continue
                if is_subdomain_or_same(e.target, s.target):
                    errors.append(
                        f"{path.name}:{e.line_no}: redundant rule '{e.raw}' already covered by "
                        f"'{s.raw}' (line {s.line_no}) in same file"
                    )

    # Cross-file exact duplicate check
    global_seen: dict[str, RuleEntry] = {}
    for entry in all_entries:
        if entry.raw in global_seen:
            prev = global_seen[entry.raw]
            errors.append(
                f"{entry.file_name}:{entry.line_no}: duplicate rule '{entry.raw}' "
                f"(already defined in {prev.file_name}:{prev.line_no})"
            )
        else:
            global_seen[entry.raw] = entry

    # Cross-file ordering / shadowing check:
    # Earlier file's DOMAIN-SUFFIX must NEVER swallow a later file's DOMAIN or DOMAIN-SUFFIX
    earlier_suffixes: list[RuleEntry] = []
    for path in files:
        entries = file_entries[path.name]
        for entry in entries:
            if entry.rule_type in {"DOMAIN", "DOMAIN-SUFFIX"}:
                for prev in earlier_suffixes:
                    if is_subdomain_or_same(entry.target, prev.target):
                        errors.append(
                            f"{entry.file_name}:{entry.line_no}: shadowed rule '{entry.raw}' "
                            f"is swallowed by earlier '{prev.raw}' in {prev.file_name}:{prev.line_no}"
                        )
        earlier_suffixes.extend(e for e in entries if e.rule_type == "DOMAIN-SUFFIX")

    # Explicit News vs AI separation check
    news_domains = {
        e.target
        for e in file_entries.get("03_Apple_News.list", [])
        if e.rule_type in {"DOMAIN", "DOMAIN-SUFFIX"}
    }
    ai_domains = {
        e.target
        for e in file_entries.get("05_Apple_AI_Relay.list", [])
        if e.rule_type in {"DOMAIN", "DOMAIN-SUFFIX"}
    }
    overlap = news_domains & ai_domains
    if overlap:
        errors.append(
            f"News/AI separation violated: overlapping domains {sorted(overlap)}"
        )

    # Print summary
    total_rules = len(all_entries)
    print(f"Checked {len(files)} rule files ({total_rules} total rules):")
    for path in files:
        print(f"  - {path.name:<28} {len(file_entries[path.name]):>3} rules")

    if errors:
        print(f"\nFAILED with {len(errors)} error(s):", file=sys.stderr)
        for err in errors:
            print(f"  [ERROR] {err}", file=sys.stderr)
        return 1

    print("\nOK: All rules passed syntax, deduplication, ordering, and News/AI separation checks.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
