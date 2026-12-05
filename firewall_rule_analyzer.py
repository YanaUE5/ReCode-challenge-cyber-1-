#!/usr/bin/env python3
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shlex
import socket
import sys
import textwrap
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional, Sequence

__version__ = "1.0.0"

DEFAULT_RISKY_PORTS: tuple = (23, 445, 1433, 3389, 5900)

RISK_NOTES: dict = {
    23: "Telnet sends credentials and data in clear text.",
    445: "SMB/CIFS is a prime target for ransomware and worms (e.g. EternalBlue).",
    1433: "A database engine should never face untrusted networks.",
    3389: "RDP is heavily brute-forced and has had wormable vulnerabilities.",
    5900: "VNC frequently runs with weak or no authentication.",
}

SERVICE_NAMES: dict = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 143: "imap", 443: "https", 445: "smb", 465: "smtps",
    587: "submission", 993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle",
    2049: "nfs", 2375: "docker-api", 3389: "rdp", 3690: "svn", 5672: "amqp",
    5900: "vnc", 5985: "winrm", 6379: "redis", 8080: "http-alt", 8443: "https-alt",
    9200: "elasticsearch", 9418: "git",
}
SHORT_NAMES: dict = {23: "Telnet", 445: "SMB", 1433: "MSSQL", 3389: "RDP", 5900: "VNC"}

ALLOW_TARGETS = frozenset({"ACCEPT"})
BLOCK_TARGETS = frozenset({"DROP", "REJECT"})
OUTBOUND_CHAINS = frozenset({"OUTPUT", "POSTROUTING"})

SEVERITY_RANK = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
KIND_LABEL = {
    "risky_port": "RISKY PORT",
    "duplicate": "DUPLICATE",
    "conflict": "CONFLICT",
    "shadowed": "SHADOWED",
    "redundant": "REDUNDANT",
}

JUMP_FLAGS = ("-j", "--jump", "-g", "--goto")
IGNORED_DIRECTIVES = frozenset({"-N", "-X", "-F", "-Z", "-E", "--new-chain",
                                "--delete-chain", "--flush", "--zero", "--rename-chain"})
POLICY_FLAGS = frozenset({"-P", "--policy"})
NOISE_MODULES = frozenset({"tcp", "udp", "sctp", "dccp", "multiport", "comment"})
LONG_TO_SHORT = {
    "--source": "-s", "--src": "-s", "--destination": "-d", "--dst": "-d",
    "--protocol": "-p", "--in-interface": "-i", "--out-interface": "-o",
    "--match": "-m", "--destination-port": "--dport", "--destination-ports": "--dports",
    "--source-port": "--sport", "--source-ports": "--sports",
}
PROTO_NUMBERS = {"6": "tcp", "17": "udp", "1": "icmp", "58": "ipv6-icmp", "0": "all"}

LINE_WIDTH = 78
_COUNTER_RE = re.compile(r"^\[\d+:\d+\]\s+")

ANSI = {
    "reset": "\033[0m", "bold": "\033[1m", "dim": "\033[2m", "red": "\033[31m",
    "green": "\033[32m", "yellow": "\033[33m", "cyan": "\033[36m",
}

PortRange = tuple


class RuleSyntaxError(ValueError):
    pass


def _is_default_net(text: str) -> bool:
    try:
        return ipaddress.ip_network(text, strict=False).prefixlen == 0
    except ValueError:
        return False


def _net_contains(outer: str, inner: str) -> bool:
    try:
        o = ipaddress.ip_network(outer, strict=False)
        i = ipaddress.ip_network(inner, strict=False)
        return o.version == i.version and i.subnet_of(o)
    except (ValueError, TypeError):
        return outer == inner


def _fmt_ports(ports: Sequence[PortRange]) -> str:
    return ",".join(str(lo) if lo == hi else f"{lo}:{hi}" for lo, hi in ports)


@dataclass(frozen=True)
class Rule:
    line_no: int
    table: str
    chain: str
    protocol: str
    sources: tuple
    source_negated: bool
    ports: tuple
    extras: tuple
    target: str
    target_args: tuple
    raw: str

    @property
    def scope(self) -> str:
        return f"{self.table}/{self.chain}"

    @property
    def match_key(self) -> tuple:
        return (self.table, self.chain, self.protocol, self.sources,
                self.source_negated, self.ports, self.extras)

    @property
    def full_key(self) -> tuple:
        return (self.match_key, self.target, self.target_args)

    @property
    def action_class(self) -> str:
        if self.target in ALLOW_TARGETS:
            return "allow"
        if self.target in BLOCK_TARGETS:
            return "block"
        return "other"

    @property
    def source_text(self) -> str:
        if not self.sources:
            return "ANY"
        text = ",".join(self.sources)
        return f"!{text}" if self.source_negated else text

    @property
    def ports_text(self) -> str:
        return _fmt_ports(self.ports)

    def traffic_text(self) -> str:
        proto = self.protocol if self.protocol != "all" else "any-proto"
        what = f"{proto}/{self.ports_text}" if self.ports else proto
        text = f"{what} from {self.source_text}"
        if self.extras:
            parts = [" ".join((opt, *vals)) for opt, vals in self.extras]
            text += f" [{'; '.join(parts)}]"
        return text

    @property
    def open_to_anyone(self) -> bool:
        if not self.sources or self.source_negated:
            return True
        return any(_is_default_net(s) for s in self.sources)

    def risky_hits(self, risky: Iterable[int]) -> list:
        return [p for p in risky if any(lo <= p <= hi for lo, hi in self.ports)]

    def covers(self, other: "Rule") -> bool:
        if self.scope != other.scope:
            return False
        if self.protocol not in ("all", other.protocol):
            return False
        if not set(self.extras) <= set(other.extras):
            return False
        if self.ports:
            if not other.ports:
                return False
            if not all(any(slo <= lo and hi <= shi for slo, shi in self.ports)
                       for lo, hi in other.ports):
                return False
        return _sources_cover(self, other)


def _sources_cover(a: Rule, b: Rule) -> bool:
    if a.source_negated or b.source_negated:
        return a.sources == b.sources and a.source_negated == b.source_negated
    if not a.sources:
        return True
    if not b.sources:
        return False
    return all(any(_net_contains(na, nb) for na in a.sources) for nb in b.sources)


@dataclass
class Finding:
    kind: str
    severity: str
    lines: tuple
    title: str
    why: str
    fix: str
    rules: tuple = ()
    notes: tuple = ()
    fid: str = ""

    def to_dict(self) -> dict:
        return {
            "id": self.fid, "kind": self.kind, "severity": self.severity,
            "lines": list(self.lines), "title": self.title, "why": self.why,
            "fix": self.fix, "rules": list(self.rules), "notes": list(self.notes),
        }


@dataclass(frozen=True)
class SkippedLine:
    line_no: int
    text: str
    reason: str


@dataclass
class Report:
    source: str
    total_lines: int
    rules: list
    skipped: list
    policies: dict
    findings: list
    advisories: list
    groups: list
    group_by: str
    risky_ports: tuple

    def severity_counts(self) -> dict:
        counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for f in self.findings:
            counts[f.severity] += 1
        return counts

    def kind_counts(self) -> dict:
        counts = {"risky_port": 0, "duplicate": 0, "conflict": 0}
        for f in self.findings:
            counts[f.kind] += 1
        return counts

    def to_dict(self) -> dict:
        return {
            "source_file": self.source,
            "summary": {
                "total_lines": self.total_lines,
                "parsed_rules": len(self.rules),
                "skipped_lines": len(self.skipped),
                "total_findings": len(self.findings),
                "by_kind": self.kind_counts(),
                "by_severity": self.severity_counts(),
            },
            "chain_policies": dict(self.policies),
            "findings": [f.to_dict() for f in self.findings],
            "advisories": [f.to_dict() for f in self.advisories],
            "group_by": self.group_by,
            "groups": self.groups,
            "skipped": [{"line": s.line_no, "text": s.text, "reason": s.reason}
                        for s in self.skipped],
        }


def _port_number(text: str, proto: str) -> int:
    if text.isdigit():
        value = int(text)
        if 0 <= value <= 65535:
            return value
        raise RuleSyntaxError(f"port out of range: {text}")
    try:
        return socket.getservbyname(text, proto) if proto in ("tcp", "udp") \
            else socket.getservbyname(text)
    except OSError:
        raise RuleSyntaxError(f"invalid port: {text!r}") from None


def _merge_ranges(ranges: Iterable[PortRange]) -> tuple:
    merged: list = []
    for lo, hi in sorted(ranges):
        if merged and lo <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
        else:
            merged.append((lo, hi))
    return tuple(merged)


def parse_port_spec(spec: str, proto: str = "tcp") -> list:
    result = []
    for part in spec.split(","):
        if not part:
            raise RuleSyntaxError(f"empty port in {spec!r}")
        lo_s, sep, hi_s = part.partition(":")
        if not sep:
            lo = hi = _port_number(lo_s, proto)
        else:
            lo = _port_number(lo_s, proto) if lo_s else 0
            hi = _port_number(hi_s, proto) if hi_s else 65535
            if lo > hi:
                lo, hi = hi, lo
        result.append((lo, hi))
    return result


def _normalise_sources(text: str) -> tuple:
    out = set()
    for part in text.split(","):
        part = part.strip()
        if not part:
            raise RuleSyntaxError(f"empty source in {text!r}")
        try:
            out.add(str(ipaddress.ip_network(part, strict=False)))
        except ValueError:
            out.add(part.lower())
    return tuple(sorted(out))


def _parse_options(tokens: Sequence[str]) -> list:
    options = []
    negated = False
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok == "!":
            negated = True
            i += 1
            continue
        if not tok.startswith("-"):
            raise RuleSyntaxError(f"unexpected token {tok!r}")
        opt = LONG_TO_SHORT.get(tok, tok)
        i += 1
        values = []
        while i < len(tokens) and not tokens[i].startswith("-"):
            if tokens[i] == "!":
                negated = True
            else:
                values.append(tokens[i])
            i += 1
        options.append((negated, opt, tuple(values)))
        negated = False
    return options


def _single(values: tuple, opt: str) -> str:
    if len(values) != 1:
        raise RuleSyntaxError(f"option {opt} needs exactly one value")
    return values[0]


def parse_rule_line(line_no: int, line: str, table: str = "filter") -> Rule:
    text = _COUNTER_RE.sub("", line.strip(), count=1)
    try:
        tokens = shlex.split(text)
    except ValueError as exc:
        raise RuleSyntaxError(f"bad quoting ({exc})") from None
    if not tokens:
        raise RuleSyntaxError("empty rule")

    head = tokens[0]
    if head not in ("-A", "--append"):
        if head in ("-I", "--insert", "-R", "--replace", "-D", "--delete"):
            raise RuleSyntaxError(f"unsupported rule command {head} (expected -A)")
        raise RuleSyntaxError("not an iptables rule")
    if len(tokens) < 2 or tokens[1].startswith("-"):
        raise RuleSyntaxError("missing chain name")
    chain, rest = tokens[1], tokens[2:]

    jump = next((i for i, t in enumerate(rest) if t in JUMP_FLAGS), None)
    if jump is None:
        raise RuleSyntaxError("missing -j target")
    if jump + 1 >= len(rest) or rest[jump + 1].startswith("-"):
        raise RuleSyntaxError("empty -j target")
    target = rest[jump + 1]
    target_args = tuple(rest[jump + 2:])

    protocol = "all"
    sources: tuple = ()
    src_neg = False
    ports: list = []
    extras: list = []
    options = _parse_options(rest[:jump])

    for neg, opt, vals in options:
        if opt == "-p":
            raw_proto = _single(vals, opt).lower()
            proto = PROTO_NUMBERS.get(raw_proto, raw_proto)
            if neg:
                extras.append(("!-p", (proto,)))
            else:
                protocol = proto

    modules_seen = []
    for neg, opt, vals in options:
        if opt == "-p":
            continue
        if opt == "-s":
            sources, src_neg = _normalise_sources(_single(vals, opt)), neg
        elif opt in ("--dport", "--dports"):
            if neg:
                extras.append(("!" + opt, vals))
            else:
                ports.extend(parse_port_spec(_single(vals, opt), protocol))
        elif opt == "-m":
            module = _single(vals, opt) if len(vals) == 1 else None
            if module is None:
                raise RuleSyntaxError("option -m needs exactly one value")
            modules_seen.append(module)
            if module not in NOISE_MODULES:
                extras.append((("!" if neg else "") + opt, vals))
        elif opt == "--comment":
            continue
        else:
            extras.append((("!" if neg else "") + opt, vals))

    return Rule(
        line_no=line_no, table=table, chain=chain, protocol=protocol,
        sources=sources, source_negated=src_neg, ports=_merge_ranges(ports),
        extras=tuple(sorted(extras)), target=target, target_args=target_args,
        raw=text,
    )


def scan(lines: Sequence[str]) -> tuple:
    table = "filter"
    rules: list = []
    policies: dict = {}
    skipped: list = []

    for no, raw in enumerate(lines, start=1):
        line = raw.strip().lstrip("\ufeff")
        if not line or line.startswith("#"):
            continue
        if line.startswith("*"):
            table = line[1:].strip() or "filter"
            continue
        if line == "COMMIT":
            table = "filter"
            continue
        if line.startswith(":"):
            parts = line[1:].split()
            if len(parts) >= 2 and parts[1] != "-":
                policies[f"{table}/{parts[0]}"] = parts[1]
            continue

        line = _COUNTER_RE.sub("", line, count=1)
        first = line.split(None, 1)[0]
        if first in IGNORED_DIRECTIVES:
            continue
        if first in POLICY_FLAGS:
            parts = line.split()
            if len(parts) >= 3:
                policies[f"{table}/{parts[1]}"] = parts[2]
            continue
        try:
            rules.append(parse_rule_line(no, line, table))
        except RuleSyntaxError as exc:
            skipped.append(SkippedLine(no, line[:120], str(exc)))
        except Exception as exc:
            skipped.append(SkippedLine(no, line[:120], f"unexpected parse error: {exc}"))
    return rules, policies, skipped


def _service_label(port: int) -> str:
    name = SHORT_NAMES.get(port) or SERVICE_NAMES.get(port)
    return f"{port} ({name})" if name else str(port)


def _lines_text(numbers: Iterable[int]) -> str:
    return ", ".join(f"L{n}" for n in numbers)


def detect_risky_ports(rules: Sequence[Rule], risky: Sequence[int]) -> list:
    findings = []
    for rule in rules:
        if (rule.table != "filter" or rule.chain in OUTBOUND_CHAINS
                or rule.target not in ALLOW_TARGETS or not rule.open_to_anyone):
            continue
        hits = rule.risky_hits(risky)
        if not hits:
            continue
        services = ", ".join(_service_label(p) for p in hits)
        notes: list = []
        severity = "HIGH"
        if rule.sources:
            notes.append(f"Source is {rule.source_text}, which still means 'almost anyone'.")
        blocker = next((e for e in rules
                        if e.line_no < rule.line_no and e.action_class == "block"
                        and e.covers(rule)), None)
        if blocker:
            severity = "MEDIUM"
            notes.append(f"Latent: currently shadowed by L{blocker.line_no} "
                         f"({blocker.target}); exposed as soon as that rule changes.")
        findings.append(Finding(
            kind="risky_port", severity=severity, lines=(rule.line_no,),
            title=f"Risky port {services} accepted from anyone on {rule.scope}",
            why=" ".join(RISK_NOTES.get(p, "Commonly attacked service.") for p in hits),
            fix="Add -s <trusted CIDR> (management subnet / VPN / bastion) or remove "
                "the rule; never expose it to the whole internet.",
            rules=(f"L{rule.line_no}  {rule.raw}",), notes=tuple(notes),
        ))
    return findings


def detect_duplicates(rules: Sequence[Rule]) -> list:
    buckets: dict = defaultdict(list)
    for rule in rules:
        buckets[rule.full_key].append(rule)
    findings = []
    for group in buckets.values():
        if len(group) < 2:
            continue
        first = group[0]
        later = [r.line_no for r in group[1:]]
        findings.append(Finding(
            kind="duplicate", severity="LOW",
            lines=tuple(r.line_no for r in group),
            title=f"{first.target} rule written {len(group)}x on {first.scope}: "
                  f"{first.traffic_text()}",
            why="Identical rules add noise, hide intent and drift apart when only "
                "one copy is edited later.",
            fix=f"Keep L{first.line_no} and delete {_lines_text(later)}.",
            rules=tuple(f"L{r.line_no}  {r.raw}" for r in group),
        ))
    return findings


def detect_conflicts(rules: Sequence[Rule]) -> list:
    buckets: dict = defaultdict(list)
    for rule in rules:
        buckets[rule.match_key].append(rule)
    findings = []
    for group in buckets.values():
        allows = [r for r in group if r.action_class == "allow"]
        blocks = [r for r in group if r.action_class == "block"]
        if not (allows and blocks):
            continue
        members = sorted(allows + blocks, key=lambda r: r.line_no)
        winner = members[0]
        loser = next(r for r in members if r.action_class != winner.action_class)
        if winner.action_class == "allow":
            severity = "HIGH"
            verdict = (f"First match wins: L{winner.line_no} ACCEPT applies, so "
                       f"L{loser.line_no} {loser.target} never takes effect and the "
                       f"traffic is OPEN.")
        else:
            severity = "MEDIUM"
            verdict = (f"First match wins: L{winner.line_no} {winner.target} applies, so "
                       f"L{loser.line_no} ACCEPT is dead code.")
        findings.append(Finding(
            kind="conflict", severity=severity,
            lines=tuple(r.line_no for r in members),
            title=f"Same traffic is both ACCEPTed and blocked on {winner.scope}: "
                  f"{winner.traffic_text()}",
            why="Contradictory rules mean the written intent and the real behaviour "
                "differ; only the first matching rule is ever evaluated.",
            fix="Decide which behaviour is intended, delete the contradicting rule "
                "and keep the remaining one in the right position.",
            rules=tuple(f"L{r.line_no}  {r.raw}" for r in members),
            notes=(verdict,),
        ))
    return findings


def detect_shadowing(rules: Sequence[Rule]) -> list:
    advisories = []
    for j, rule in enumerate(rules):
        if rule.action_class == "other":
            continue
        for earlier in rules[:j]:
            if (earlier.action_class == "other" or earlier.scope != rule.scope
                    or earlier.match_key == rule.match_key or not earlier.covers(rule)):
                continue
            if earlier.action_class != rule.action_class:
                severity = "MEDIUM" if rule.action_class == "block" else "LOW"
                kind, what = "shadowed", (
                    f"L{rule.line_no} {rule.target} can never fire; L{earlier.line_no} "
                    f"{earlier.target} already decides this traffic.")
            else:
                severity, kind, what = "LOW", "redundant", (
                    f"L{rule.line_no} is already implied by the broader L{earlier.line_no}.")
            advisories.append(Finding(
                kind=kind, severity=severity, lines=(earlier.line_no, rule.line_no),
                title=f"{rule.target} L{rule.line_no} is {kind} by L{earlier.line_no} "
                      f"on {rule.scope}",
                why=what, fix=f"Reorder or remove L{rule.line_no}; review whether "
                              f"L{earlier.line_no} is broader than intended.",
                rules=(f"L{earlier.line_no}  {earlier.raw}",
                       f"L{rule.line_no}  {rule.raw}"),
            ))
            break
    return advisories


def _source_sort_key(rule: Rule) -> tuple:
    if not rule.sources:
        return (3, 0, 0, "")
    try:
        net = ipaddress.ip_network(rule.sources[0], strict=False)
        return (0 if net.version == 4 else 1, int(net.network_address), net.prefixlen, "")
    except ValueError:
        return (2, 0, 0, rule.sources[0])


def _group_key(rule: Rule, group_by: str) -> tuple:
    if group_by == "port":
        if not rule.ports:
            return (10 ** 6, ""), "(no port / all ports)"
        label = rule.ports_text
        if len(rule.ports) == 1 and rule.ports[0][0] == rule.ports[0][1]:
            port = rule.ports[0][0]
            name = SERVICE_NAMES.get(port) or SHORT_NAMES.get(port)
            label = f"{port} ({name})" if name else str(port)
        return (rule.ports[0][0], rule.ports_text), label
    if group_by == "source":
        return _source_sort_key(rule), ("ANY source" if not rule.sources else rule.source_text)
    return (rule.target,), rule.target


def build_groups(rules: Sequence[Rule], group_by: str, ids_by_line: dict) -> list:
    scopes: dict = defaultdict(list)
    for rule in rules:
        scopes[rule.scope].append(rule)

    groups = []
    for scope in sorted(scopes):
        buckets: dict = {}
        for rule in scopes[scope]:
            sort_key, label = _group_key(rule, group_by)
            buckets.setdefault((sort_key, label), []).append(rule)
        for (sort_key, label) in sorted(buckets, key=lambda k: k[0]):
            members = sorted(buckets[(sort_key, label)], key=lambda r: r.line_no)
            groups.append({
                "scope": scope,
                "label": label,
                "count": len(members),
                "rules": [{
                    "line": r.line_no, "action": r.target, "protocol": r.protocol,
                    "source": r.source_text, "ports": r.ports_text,
                    "findings": ids_by_line.get(r.line_no, []),
                } for r in members],
            })
    return groups


def analyze(lines: Sequence[str], source: str = "<input>",
            risky_ports: Sequence[int] = DEFAULT_RISKY_PORTS,
            deep: bool = False, group_by: str = "port") -> Report:
    rules, policies, skipped = scan(lines)

    findings = (detect_risky_ports(rules, risky_ports)
                + detect_duplicates(rules) + detect_conflicts(rules))
    findings.sort(key=lambda f: (SEVERITY_RANK[f.severity], f.lines[0], f.kind))
    for n, f in enumerate(findings, start=1):
        f.fid = f"F{n}"

    advisories = detect_shadowing(rules) if deep else []
    advisories.sort(key=lambda f: (SEVERITY_RANK[f.severity], f.lines[-1]))
    for n, f in enumerate(advisories, start=1):
        f.fid = f"A{n}"

    ids_by_line: dict = defaultdict(list)
    for f in findings + advisories:
        for line_no in f.lines:
            ids_by_line[line_no].append(f.fid)

    return Report(
        source=source, total_lines=len(lines), rules=rules, skipped=skipped,
        policies=policies, findings=findings, advisories=advisories,
        groups=build_groups(rules, group_by, ids_by_line),
        group_by=group_by, risky_ports=tuple(risky_ports),
    )


def _paint(text: str, on: bool, *styles: str) -> str:
    if not on:
        return text
    return "".join(ANSI[s] for s in styles) + text + ANSI["reset"]


def _kv(label: str, value: str, on: bool, indent: int = 6, width: int = 5) -> str:
    prefix = " " * indent + f"{label:<{width}}: "
    wrapped = textwrap.fill(value, LINE_WIDTH, initial_indent=prefix,
                            subsequent_indent=" " * len(prefix),
                            break_long_words=False, break_on_hyphens=False)
    return wrapped.replace(label, _paint(label, on, "dim"), 1) if on else wrapped


def _render_finding(f: Finding, on: bool) -> list:
    sev_style = {"HIGH": ("red", "bold"), "MEDIUM": ("yellow", "bold"), "LOW": ("cyan",)}
    tag = _paint(f"[{f.severity}]", on, *sev_style[f.severity])
    out = [f"  {_paint(f.fid.ljust(3), on, 'bold')} {tag} "
           f"{KIND_LABEL[f.kind]}  ({_lines_text(f.lines)})"]
    out.append(textwrap.fill(f.title, LINE_WIDTH, initial_indent="      ",
                             subsequent_indent="      ", break_long_words=False,
                             break_on_hyphens=False))
    for rule_text in f.rules:
        out.append(_kv("rule", rule_text, on))
    for note in f.notes:
        out.append(_kv("note", note, on))
    out.append(_kv("why", f.why, on))
    out.append(_kv("fix", f.fix, on))
    return out


def render_text(report: Report, use_color: bool) -> str:
    on = use_color
    out: list = []
    bar = "=" * LINE_WIDTH
    out += [_paint("FIREWALL RULE ANALYZER", on, "bold", "cyan"), bar]

    sev = report.severity_counts()
    out.append(f"File      : {report.source}")
    out.append(f"Rules     : {len(report.rules)} parsed | {len(report.skipped)} skipped "
               f"(of {report.total_lines} lines)")
    out.append(f"Findings  : {len(report.findings)}  "
               f"(HIGH {sev['HIGH']}, MEDIUM {sev['MEDIUM']}, LOW {sev['LOW']})")
    kinds = report.kind_counts()
    out.append(f"By type   : risky port {kinds['risky_port']} | duplicate "
               f"{kinds['duplicate']} | conflict {kinds['conflict']}")
    if report.policies:
        pols = []
        for scope, pol in sorted(report.policies.items()):
            warn = " (default-allow!)" if pol == "ACCEPT" and scope in (
                "filter/INPUT", "filter/FORWARD") else ""
            pols.append(f"{scope}={pol}{warn}")
        out.append("Policies  : " + "  ".join(pols))
    out.append("-" * LINE_WIDTH)

    out.append(_paint("[1] FINDINGS", on, "bold"))
    if not report.findings:
        out.append(_paint("  No risky, duplicate or conflicting rules detected.", on, "green"))
    for f in report.findings:
        out += _render_finding(f, on)
        out.append("")
    if report.findings:
        out.pop()

    out += ["", _paint(f"[2] RULE GROUPS (by {report.group_by})", on, "bold")]
    if not report.groups:
        out.append("  No rules to group.")
    columns = {"port": ("protocol", "source"), "source": ("protocol", "ports"),
               "action": ("protocol", "source", "ports")}[report.group_by]
    current_scope = None
    for grp in report.groups:
        if grp["scope"] != current_scope:
            current_scope = grp["scope"]
            pol = report.policies.get(current_scope)
            out.append(_paint(f"  {current_scope}" + (f"  (policy {pol})" if pol else ""),
                              on, "bold"))
        noun = "rule" if grp["count"] == 1 else "rules"
        out.append(f"    {grp['label']}  - {grp['count']} {noun}")
        for r in grp["rules"]:
            cells = [f"L{r['line']:<4}", f"{r['action']:<7}"] if report.group_by != "action" \
                else [f"L{r['line']:<4}"]
            for col in columns:
                width = {"protocol": 5, "source": 20, "ports": 12}[col]
                cells.append(f"{r[col] or '-':<{width}}")
            line = "      " + " ".join(cells).rstrip()
            if r["findings"]:
                line += "  <- " + ",".join(r["findings"])
                line = _paint(line, on, "yellow")
            out.append(line)

    if report.skipped:
        out += ["", _paint("[3] SKIPPED LINES (could not be parsed as rules)", on, "bold")]
        for s in report.skipped[:15]:
            out.append(f"  L{s.line_no}: {s.reason}  | {s.text}")
        if len(report.skipped) > 15:
            out.append(f"  ... and {len(report.skipped) - 15} more")

    if report.advisories:
        out += ["", _paint("[ADVISORIES] shadowed / redundant rules (not counted as findings)",
                           on, "bold")]
        for f in report.advisories:
            out += _render_finding(f, on)
            out.append("")
        out.pop()

    out.append(bar)
    return "\n".join(out)


def _port_list(text: str) -> tuple:
    try:
        ports = tuple(int(p) for p in text.split(",") if p.strip())
    except ValueError:
        raise argparse.ArgumentTypeError("expected comma-separated port numbers") from None
    if not ports or any(not 0 < p <= 65535 for p in ports):
        raise argparse.ArgumentTypeError("ports must be in 1..65535")
    return ports


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="firewall_rule_analyzer.py",
        description="Audit an iptables-save rules file for risky exposure, "
                    "duplicate rules and conflicting rules.",
        epilog="Exit codes: 0 ok | 1 unreadable input | 2 bad usage | "
               "3 findings reached --fail-on severity",
    )
    p.add_argument("rules_file", help="iptables-save file to analyse ('-' reads stdin)")
    p.add_argument("--group-by", choices=("port", "source", "action"), default="port",
                   help="how related rules are grouped in the report (default: port)")
    p.add_argument("--deep", action="store_true",
                   help="also report shadowed / redundant rules (advisory, not counted)")
    p.add_argument("--risky-ports", type=_port_list, default=DEFAULT_RISKY_PORTS,
                   metavar="P1,P2,...",
                   help="ports treated as risky (default: 23,445,1433,3389,5900)")
    p.add_argument("--json", action="store_true", dest="as_json",
                   help="machine-readable JSON instead of the text report")
    p.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    p.add_argument("--fail-on", choices=("high", "medium", "low", "none"), default="none",
                   help="exit with code 3 if a finding of this severity or worse exists "
                        "(for CI use; default: never)")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def _use_color(disabled: bool) -> bool:
    return not disabled and "NO_COLOR" not in os.environ and sys.stdout.isatty()


def _read_lines(path: str) -> list:
    if path == "-":
        data = sys.stdin.read()
    else:
        data = Path(path).read_text(encoding="utf-8-sig", errors="replace")
    return data.splitlines()


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        lines = _read_lines(args.rules_file)
    except OSError as exc:
        print(f"error: cannot read {args.rules_file!r}: {exc.strerror or exc}", file=sys.stderr)
        return 1

    report = analyze(lines, source=args.rules_file if args.rules_file != "-" else "<stdin>",
                     risky_ports=args.risky_ports, deep=args.deep, group_by=args.group_by)
    try:
        if args.as_json:
            print(json.dumps(report.to_dict(), indent=2))
        else:
            print(render_text(report, _use_color(args.no_color)))
        sys.stdout.flush()
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())

    if args.fail_on != "none":
        limit = SEVERITY_RANK[args.fail_on.upper()]
        if any(SEVERITY_RANK[f.severity] <= limit for f in report.findings):
            return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())