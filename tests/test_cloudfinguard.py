import csv
import json
import os
import random
import tempfile
from datetime import datetime, timedelta

from cloudfinguard import Rules, audit, compare, load_weights, score
from cloudfinguard import accessaudit, controlscore

DOMAINS = controlscore.DOMAINS


def _controls(seed=0, evidence="yes"):
    r = random.Random(seed)
    rows = []
    for d in DOMAINS:
        for k in range(3):
            rows.append({"domain": d, "control_id": f"{d[:2].upper()}-{k}", "control": f"{d} control {k}",
                         "rating": float(r.randint(2, 5)), "evidence": evidence,
                         "nist_csf_function": r.choice(controlscore.CSF_FUNCTIONS)})
    return rows


def _write_controls(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["domain", "control_id", "control", "rating", "evidence",
                                           "nist_csf_function"])
        w.writeheader()
        w.writerows(rows)


def test_missing_evidence_lowers_domain_score_and_equal_weights_average_domains():
    rows = [{"domain": "identity_access", "control_id": "IA-1", "control": "MFA", "rating": 4.0,
             "evidence": "yes", "nist_csf_function": "Protect"},
            {"domain": "identity_access", "control_id": "IA-2", "control": "reviews", "rating": 4.0,
             "evidence": "no", "nist_csf_function": "Protect"},
            {"domain": "vendor_risk", "control_id": "VR-1", "control": "assess", "rating": 1.0,
             "evidence": "no", "nist_csf_function": "Govern"},
            {"domain": "vendor_risk", "control_id": "VR-2", "control": "unrated", "rating": None,
             "evidence": None, "nist_csf_function": None}]
    report = score(rows)
    scores = {d["domain"]: d["score"] for d in report["domains"]}
    assert scores == {"identity_access": 3.5, "vendor_risk": 1.0}  # penalty floors at 1
    assert report["readiness_index"] == 2.25
    assert report["not_assessed"] == 1 and report["without_evidence"] == 2
    no_penalty = {d["domain"]: d["score"] for d in score(rows, penalty=0)["domains"]}
    assert no_penalty["identity_access"] == 4.0


def test_alam2023_preset_normalizes_five_domains_and_zeroes_the_rest():
    report = score(_controls(seed=3), weights=load_weights("alam2023"))
    weights = {d["domain"]: d["weight"] for d in report["domains"]}
    assert abs(sum(weights.values()) - 1) < 1e-12
    assert abs(weights["framework_implementation"] - 0.29 / 1.07) < 1e-12
    assert weights["vendor_risk"] == weights["identity_access"] == weights["operational_resilience"] == 0
    expected = sum(d["weight"] * d["score"] for d in report["domains"])
    assert abs(report["readiness_index"] - expected) < 1e-12


def test_gaps_put_low_ratings_in_heavy_domains_first_and_compare_reports_change():
    rows = _controls(seed=5)
    for r in rows:
        r["rating"] = 4.0
    rows[0].update(rating=2.0)                      # framework_implementation (weight 0.29)
    rows[-1].update(rating=1.0)                     # operational_resilience (weight 0)
    rows[4].update(rating=2.0, evidence="no")       # data_privacy, effective 1
    report = score(rows, weights=load_weights("alam2023"))
    order = [g["domain"] for g in report["gaps"]]
    assert order == ["data_privacy", "framework_implementation", "operational_resilience"]
    later = score([dict(r, rating=4.0, evidence="yes") for r in rows], weights=load_weights("alam2023"))
    change = compare(report, later)
    delta = {r["domain"]: r["change"] for r in change["domains"]}
    assert delta["data_privacy"] == (4 - (4 + 4 + 1) / 3)
    assert delta["vendor_risk"] == 0
    assert change["index_change"] > 0


def test_controlscore_cli_exit_codes_and_weights_file(capsys):
    folder = tempfile.mkdtemp()
    path = os.path.join(folder, "a.csv")
    _write_controls(path, _controls(seed=7, evidence="no"))
    weights = os.path.join(folder, "w.json")
    with open(weights, "w", encoding="utf-8") as fh:
        json.dump({"identity_access": 1}, fh)
    assert controlscore.main([path, "--fail-below", "4.5"]) == 1
    assert controlscore.main([path, "--fail-below", "1.0"]) == 0
    assert "readiness index" in capsys.readouterr().out
    assert controlscore.main([path, "--weights", weights, "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    ia = [d for d in out["domains"] if d["domain"] == "identity_access"][0]
    assert ia["weight"] == 1.0 and out["readiness_index"] == ia["score"]
    blank = os.path.join(folder, "blank.csv")
    _write_controls(blank, [dict(r, rating="", evidence="") for r in _controls()])
    assert controlscore.main([blank]) == 2
    assert controlscore.main([os.path.join(folder, "missing.csv")]) == 2


def _ev(t, user, action, resource="auth:portal", result="success", role="ap_clerk", ip="10.0.0.1"):
    return {"time": t, "user": user, "action": action, "resource": resource, "result": result,
            "role": role, "ip": ip}


def _normal_log(seed=1, days=40):
    """Weekday business-hours activity with no injected issues."""
    r = random.Random(seed)
    events = []
    start = datetime(2026, 7, 1)
    for day in range(days):
        d = start + timedelta(days=day)
        if d.weekday() >= 5:
            continue
        for k, user in enumerate(["ana", "ben", "cai", "dev"]):
            t = d.replace(hour=9) + timedelta(minutes=r.randint(0, 400))
            ip = f"10.0.0.{k}"
            events.append(_ev(t, user, "login", ip=ip))
            action = "approve_payment" if user == "dev" else "create_payment"
            events.append(_ev(t + timedelta(minutes=5), user, action, f"payment:P-{day}-{k}", ip=ip))
    return events


def test_clean_log_has_no_findings():
    report = audit(_normal_log())
    assert report["findings"] == [] and report["users"] == 4


def test_failed_login_burst_severity_depends_on_later_success():
    t = datetime(2026, 7, 6, 10, 0)
    fails = [_ev(t + timedelta(minutes=i), "eve", "login", result="failure") for i in range(5)]
    medium = audit(_normal_log() + fails)
    assert [(f["rule"], f["severity"]) for f in medium["findings"]] == [("failed_login_burst", "medium")]
    high = audit(_normal_log() + fails + [_ev(t + timedelta(minutes=8), "eve", "login")])
    assert high["findings"][0]["severity"] == "high"
    assert audit(_normal_log() + fails[:4])["findings"] == []  # below the threshold


def test_off_hours_dormant_privilege_sod_and_new_ip_rules():
    events = _normal_log(days=70)
    events += [_ev(datetime(2026, 7, 4, 23, 30), "ana", "create_payment", "payment:X1"),   # Saturday night
               _ev(datetime(2026, 7, 1, 9, 0), "zed", "login"),
               _ev(datetime(2026, 8, 20, 9, 0), "zed", "login"),
               _ev(datetime(2026, 8, 20, 9, 5), "zed", "update_vendor", "vendor:V1"),
               _ev(datetime(2026, 8, 3, 9, 0), "it", "grant_role", "user:ben", role="it_admin"),
               _ev(datetime(2026, 8, 3, 9, 20), "ben", "approve_payment", "payment:B1"),
               _ev(datetime(2026, 8, 3, 9, 25), "ben", "create_payment", "payment:B1"),
               _ev(datetime(2026, 9, 1, 11, 0), "cai", "create_payment", "payment:C9", ip="192.0.2.9")]
    found = {(f["rule"], f["user"]) for f in audit(events)["findings"]}
    assert found == {("off_hours_sensitive", "ana"), ("dormant_account", "zed"),
                     ("privilege_then_sensitive", "ben"), ("sod_conflict", "ben"),
                     ("new_ip_sensitive", "cai")}
    narrow = audit(events, Rules(sensitive=("vendor",)))
    assert {f["rule"] for f in narrow["findings"]} == {"dormant_account", "sod_conflict"}


def test_accessaudit_cli_fail_on_and_json(capsys):
    folder = tempfile.mkdtemp()
    path = os.path.join(folder, "log.csv")
    events = _normal_log() + [_ev(datetime(2026, 7, 5, 2, 0), "ana", "create_payment", "payment:Z")]
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(accessaudit.REQUIRED)
        for e in events:
            w.writerow([e["time"].isoformat(), e["user"], e["action"], e["resource"], e["result"],
                        e["role"], e["ip"]])
    assert accessaudit.main([path, "--fail-on", "medium"]) == 1
    assert accessaudit.main([path, "--fail-on", "high"]) == 0
    assert "off_hours_sensitive" in capsys.readouterr().out
    assert accessaudit.main([path, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["summary"] == {"high": 0, "medium": 1, "low": 0}
    assert accessaudit.main([path, "--business-hours", "0-24", "--fail-on", "low"]) == 1  # Sunday
    with open(path, "a", encoding="utf-8") as fh:
        fh.write("not-a-date,ana,login,auth:portal,success,ap_clerk,10.0.0.1\n")
    assert accessaudit.main([path]) == 2
