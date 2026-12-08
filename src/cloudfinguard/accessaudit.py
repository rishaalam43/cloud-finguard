"""accessaudit - rule-based review of access logs from financial systems.

Reads an access log (timestamp, user, action, resource, result, role, ip) and
flags patterns that deserve a reviewer's attention. Every rule is a simple,
documented check with adjustable thresholds; a finding is a lead, not proof.

A *sensitive action* is a successful event whose resource category (the text
before ":" in the resource, e.g. "payment" in "payment:PAY-1001") is in the
sensitive set (default: payment, vendor, bank_account, payroll, journal) and
whose action is not a read (view, login, logout).

Rules and severities:
- failed_login_burst: N or more failed logins by one user within M minutes
  (default 5 in 10). High if a successful login follows within M minutes,
  otherwise medium.
- off_hours_sensitive: sensitive action outside business hours (default
  07:00-19:00, Monday to Friday). Medium.
- dormant_account: user with no activity for D days or more (default 30)
  performs a sensitive action within 24 hours of returning. High.
- privilege_then_sensitive: a privilege change (a successful grant_role,
  change_role or add_role event whose resource is "user:<name>", or a change
  in the user's role column) followed by a sensitive action by that user
  within W minutes (default 60). High.
- sod_conflict: one user performs both actions of a conflicting pair
  (create_payment + approve_payment, or create_vendor + approve_payment) on
  the same resource or on the same calendar day. High.
- new_ip_sensitive: sensitive action from an IP address first used by that
  user in the previous 24 hours, once the user has at least B earlier events
  (default 20). Low.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple

SEVERITIES = ("high", "medium", "low")
READ_ACTIONS = {"view", "login", "logout"}
PRIVILEGE_ACTIONS = {"grant_role", "change_role", "add_role"}
SOD_PAIRS = (("create_payment", "approve_payment"), ("create_vendor", "approve_payment"))
REQUIRED = ("timestamp", "user", "action", "resource", "result", "role", "ip")


@dataclass
class Rules:
    """Thresholds for the audit rules."""
    burst_count: int = 5
    burst_minutes: int = 10
    business_start: int = 7
    business_end: int = 19
    dormant_days: int = 30
    privilege_minutes: int = 60
    ip_baseline: int = 20
    sensitive: Tuple[str, ...] = ("payment", "vendor", "bank_account", "payroll", "journal")


def read_log(path: str) -> List[Dict]:
    """Read an access-log CSV into event dicts sorted by time."""
    with open(path, newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        missing = [c for c in REQUIRED if c not in (reader.fieldnames or [])]
        if missing:
            raise ValueError(f"columns not found in {path}: {missing}")
        events = []
        for line, row in enumerate(reader, start=2):
            stamp = (row["timestamp"] or "").strip().rstrip("Z")
            try:
                time = datetime.fromisoformat(stamp)
            except ValueError:
                raise ValueError(f"{path} line {line}: bad timestamp {stamp!r}") from None
            result = (row["result"] or "").strip().lower()
            if result not in ("success", "failure"):
                raise ValueError(f"{path} line {line}: result must be success or failure")
            events.append({"time": time, "user": row["user"].strip(),
                           "action": row["action"].strip().lower(), "resource": row["resource"].strip(),
                           "result": result, "role": row["role"].strip(), "ip": row["ip"].strip()})
    if not events:
        raise ValueError(f"{path} has no events")
    events.sort(key=lambda e: e["time"])
    return events


def _category(resource: str) -> str:
    return resource.split(":", 1)[0].strip().lower()


def is_sensitive(event: Dict, rules: Rules) -> bool:
    return (event["result"] == "success" and event["action"] not in READ_ACTIONS
            and _category(event["resource"]) in rules.sensitive)


def _finding(severity: str, rule: str, event: Dict, detail: str) -> Dict:
    return {"severity": severity, "rule": rule, "time": event["time"].isoformat(timespec="minutes"),
            "user": event["user"], "resource": event["resource"], "detail": detail}


def failed_login_bursts(by_user: Dict[str, List[Dict]], rules: Rules) -> List[Dict]:
    out = []
    window = timedelta(minutes=rules.burst_minutes)
    for evs in by_user.values():
        fails = [e for e in evs if e["action"] == "login" and e["result"] == "failure"]
        i = 0
        while i < len(fails):
            j = i
            while j + 1 < len(fails) and fails[j + 1]["time"] - fails[i]["time"] <= window:
                j += 1
            count = j - i + 1
            if count < rules.burst_count:
                i += 1
                continue
            end = fails[j]["time"]
            success = any(e["action"] == "login" and e["result"] == "success"
                          and end < e["time"] <= end + window for e in evs)
            ips = ", ".join(sorted({f["ip"] for f in fails[i:j + 1]}))
            detail = f"{count} failed logins from {ips}" + ("; then a successful login" if success else "")
            out.append(_finding("high" if success else "medium", "failed_login_burst", fails[i], detail))
            i = j + 1
    return out


def off_hours_access(events: List[Dict], rules: Rules) -> List[Dict]:
    out = []
    for e in events:
        t = e["time"]
        if is_sensitive(e, rules) and (t.weekday() >= 5 or not rules.business_start <= t.hour < rules.business_end):
            out.append(_finding("medium", "off_hours_sensitive", e,
                                f"{e['action']} on {t.strftime('%A')} at {t.strftime('%H:%M')}"))
    return out


def dormant_accounts(by_user: Dict[str, List[Dict]], rules: Rules) -> List[Dict]:
    out = []
    gap = timedelta(days=rules.dormant_days)
    for evs in by_user.values():
        for k in range(1, len(evs)):
            idle = evs[k]["time"] - evs[k - 1]["time"]
            if idle < gap:
                continue
            returned = evs[k]["time"]
            for e in evs[k:]:
                if e["time"] - returned > timedelta(hours=24):
                    break
                if is_sensitive(e, rules):
                    out.append(_finding("high", "dormant_account", e,
                                        f"{e['action']} after {idle.days} days without activity"))
                    break
    return out


def privilege_escalations(events: List[Dict], by_user: Dict[str, List[Dict]], rules: Rules) -> List[Dict]:
    window = timedelta(minutes=rules.privilege_minutes)
    changes: Dict[str, List[Tuple[datetime, str]]] = {}
    for e in events:
        if e["action"] in PRIVILEGE_ACTIONS and e["result"] == "success" and _category(e["resource"]) == "user":
            target = e["resource"].split(":", 1)[1].strip()
            changes.setdefault(target, []).append((e["time"], f"{e['action']} by {e['user']}"))
    for user, evs in by_user.items():
        previous_role = None
        for e in evs:
            if previous_role and e["role"] and e["role"] != previous_role:
                explained = any(timedelta(0) <= e["time"] - t <= window for t, _ in changes.get(user, []))
                if not explained:
                    changes.setdefault(user, []).append((e["time"], f"role changed {previous_role} -> {e['role']}"))
            previous_role = e["role"] or previous_role
    out = []
    for user, items in changes.items():
        flagged = set()
        for changed_at, how in sorted(items):
            for e in by_user.get(user, []):
                if changed_at <= e["time"] <= changed_at + window and is_sensitive(e, rules):
                    if id(e) not in flagged:
                        flagged.add(id(e))
                        minutes = int((e["time"] - changed_at).total_seconds() // 60)
                        out.append(_finding("high", "privilege_then_sensitive", e,
                                            f"{e['action']} {minutes} min after {how}"))
                    break
    return out


def sod_conflicts(by_user: Dict[str, List[Dict]]) -> List[Dict]:
    out = []
    for evs in by_user.values():
        done = [e for e in evs if e["result"] == "success"]
        for first, second in SOD_PAIRS:
            starts = [e for e in done if e["action"] == first]
            reported = set()
            for e in done:
                if e["action"] != second or not starts:
                    continue
                match = next((s for s in starts if s["resource"] == e["resource"]
                              or s["time"].date() == e["time"].date()), None)
                key = (match["resource"], e["time"].date()) if match else None
                if match and key not in reported:
                    reported.add(key)
                    how = "same resource" if match["resource"] == e["resource"] else "same day"
                    out.append(_finding("high", "sod_conflict", e,
                                        f"{first} ({match['resource']}) and {second} by one user, {how}"))
    return out


def new_ips(by_user: Dict[str, List[Dict]], rules: Rules) -> List[Dict]:
    out = []
    for evs in by_user.values():
        first_seen: Dict[str, Tuple[datetime, int]] = {}
        reported = set()
        for index, e in enumerate(evs):
            seen_at, seen_index = first_seen.setdefault(e["ip"], (e["time"], index))
            if (e["ip"] and e["ip"] not in reported and seen_index >= rules.ip_baseline
                    and e["time"] - seen_at <= timedelta(hours=24) and is_sensitive(e, rules)):
                reported.add(e["ip"])
                out.append(_finding("low", "new_ip_sensitive", e, f"{e['action']} from new IP {e['ip']}"))
    return out


def audit(events: List[Dict], rules: Optional[Rules] = None) -> Dict:
    """Run every rule over the events (dicts with a datetime 'time') and summarize."""
    if not events:
        raise ValueError("no events to audit")
    rules = rules or Rules()
    events = sorted(events, key=lambda e: e["time"])
    by_user: Dict[str, List[Dict]] = {}
    for e in events:
        by_user.setdefault(e["user"], []).append(e)
    findings = (failed_login_bursts(by_user, rules) + off_hours_access(events, rules)
                + dormant_accounts(by_user, rules) + privilege_escalations(events, by_user, rules)
                + sod_conflicts(by_user) + new_ips(by_user, rules))
    findings.sort(key=lambda f: (SEVERITIES.index(f["severity"]), f["time"], f["user"]))
    by_rule: Dict[str, Dict[str, int]] = {}
    for f in findings:
        by_rule.setdefault(f["rule"], {s: 0 for s in SEVERITIES})[f["severity"]] += 1
    return {"events": len(events), "users": len(by_user),
            "start": events[0]["time"].isoformat(timespec="minutes"),
            "end": events[-1]["time"].isoformat(timespec="minutes"),
            "summary": {s: sum(f["severity"] == s for f in findings) for s in SEVERITIES},
            "by_rule": by_rule, "findings": findings}


def render(report: Dict) -> str:
    s = report["summary"]
    lines = [f"events: {report['events']} from {report['users']} users, "
             f"{report['start'].replace('T', ' ')} to {report['end'].replace('T', ' ')}",
             f"findings: {sum(s.values())}  (high {s['high']}, medium {s['medium']}, low {s['low']})"]
    if not report["findings"]:
        return "\n".join(lines)
    lines += ["", f"{'rule':<26}  high  medium  low"]
    for rule, counts in sorted(report["by_rule"].items()):
        lines.append(f"{rule:<26}  {counts['high']:>4}  {counts['medium']:>6}  {counts['low']:>3}")
    uw = max(len("user"), *(len(f["user"]) for f in report["findings"]))
    lines += ["", f"severity  time              {'user':<{uw}}  {'rule':<24}  detail"]
    for f in report["findings"]:
        lines.append(f"{f['severity']:<8}  {f['time'].replace('T', ' ')}  {f['user']:<{uw}}  "
                     f"{f['rule']:<24}  {f['detail']} [{f['resource']}]")
    return "\n".join(lines)


def main(argv=None) -> int:
    d = Rules()
    p = argparse.ArgumentParser(prog="accessaudit", description=__doc__.split("\n\n")[0])
    p.add_argument("log", help="access-log CSV")
    p.add_argument("--sensitive", default=",".join(d.sensitive),
                   help="comma-separated sensitive resource categories")
    p.add_argument("--burst-count", type=int, default=d.burst_count)
    p.add_argument("--burst-minutes", type=int, default=d.burst_minutes)
    p.add_argument("--business-hours", default=f"{d.business_start}-{d.business_end}",
                   help="START-END hours, Monday to Friday (default 7-19)")
    p.add_argument("--dormant-days", type=int, default=d.dormant_days)
    p.add_argument("--privilege-window", type=int, default=d.privilege_minutes, help="minutes")
    p.add_argument("--ip-baseline", type=int, default=d.ip_baseline)
    p.add_argument("--json", action="store_true")
    p.add_argument("--fail-on", choices=SEVERITIES,
                   help="exit with status 1 when a finding of this severity or higher exists")
    args = p.parse_args(argv)
    try:
        start, end = (int(h) for h in args.business_hours.split("-"))
        rules = Rules(args.burst_count, args.burst_minutes, start, end, args.dormant_days,
                      args.privilege_window, args.ip_baseline,
                      tuple(c.strip().lower() for c in args.sensitive.split(",") if c.strip()))
        report = audit(read_log(args.log), rules)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2) if args.json else render(report))
    if args.fail_on:
        limit = SEVERITIES.index(args.fail_on)
        if any(report["summary"][s] for s in SEVERITIES[:limit + 1]):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
