"""Regenerate the synthetic example files in this folder.

    python examples/make_examples.py

All data are synthetic. The access log uses fictional users, private and documentation
IP ranges, with a handful of injected issues for accessaudit to find.
"""
import csv
import json
import random
from datetime import date, datetime, time, timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parent

# control_id, domain, NIST CSF 2.0 Function, control, (Q1 rating, evidence), (Q3 rating, evidence)
CONTROLS = [
    ("FI-01", "framework_implementation", "Govern", "Information security policy approved by management and reviewed annually", (3, "yes"), (4, "yes")),
    ("FI-02", "framework_implementation", "Govern", "Cybersecurity framework adopted with named control owners", (2, "no"), (3, "yes")),
    ("FI-03", "framework_implementation", "Identify", "Annual risk assessment of systems that hold financial data", (3, "yes"), (4, "yes")),
    ("FI-04", "framework_implementation", "Identify", "Inventory of cloud and on-premises assets holding financial data", (2, "no"), (3, "no")),
    ("DP-01", "data_privacy", "Protect", "Financial data encrypted at rest in the cloud accounting platform", (4, "yes"), (4, "yes")),
    ("DP-02", "data_privacy", "Protect", "Encryption in transit for all accounting integrations and APIs", (4, "yes"), (5, "yes")),
    ("DP-03", "data_privacy", "Identify", "Financial and personal data classified with retention rules", (2, "no"), (3, "yes")),
    ("DP-04", "data_privacy", "Protect", "Data loss prevention on bulk exports of ledgers and customer records", (2, "no"), (2, "no")),
    ("CG-01", "cloud_governance", "Govern", "Cloud provider security attestations (e.g. SOC reports) reviewed yearly", (3, "no"), (3, "yes")),
    ("CG-02", "cloud_governance", "Detect", "Cloud configuration monitored against an approved baseline", (2, "no"), (2, "no")),
    ("CG-03", "cloud_governance", "Govern", "Shared-responsibility split documented for each cloud service", (3, "yes"), (3, "yes")),
    ("CG-04", "cloud_governance", "Recover", "Accounting data backed up to storage outside the primary provider", (3, "yes"), (4, "yes")),
    ("RC-01", "regulatory_compliance", "Govern", "Applicable financial and privacy regulations mapped to controls", (3, "yes"), (3, "yes")),
    ("RC-02", "regulatory_compliance", "Identify", "Internal controls over financial reporting tested and results tracked", (4, "yes"), (4, "yes")),
    ("RC-03", "regulatory_compliance", "Respond", "Breach notification procedure aligned with legal deadlines", (2, "no"), (3, "yes")),
    ("RC-04", "regulatory_compliance", "Govern", "Compliance evidence retained and retrievable for auditors", (3, "yes"), (3, "yes")),
    ("EA-01", "employee_awareness", "Protect", "Security awareness training completed by all finance staff each year", (2, "no"), (4, "yes")),
    ("EA-02", "employee_awareness", "Protect", "Quarterly phishing simulations for finance and accounts payable staff", (1, "no"), (3, "yes")),
    ("EA-03", "employee_awareness", "Protect", "Payment-fraud and invoice-redirection procedures known to AP staff", (2, "no"), (3, "no")),
    ("VR-01", "vendor_risk", "Govern", "Security assessment before onboarding vendors with access to financial data", (1, "no"), (2, "yes")),
    ("VR-02", "vendor_risk", "Govern", "Vendor contracts include security and breach-notification clauses", (3, "yes"), (3, "yes")),
    ("VR-03", "vendor_risk", "Protect", "Vendor accounts reviewed and revoked at contract end", (2, "no"), (2, "no")),
    ("VR-04", "vendor_risk", "Govern", "Critical vendors reassessed at least annually", (1, "no"), (2, "no")),
    ("IA-01", "identity_access", "Protect", "Multi-factor authentication for every accounting system user", (4, "yes"), (5, "yes")),
    ("IA-02", "identity_access", "Protect", "Quarterly user access reviews for financial applications", (2, "no"), (3, "yes")),
    ("IA-03", "identity_access", "Protect", "Segregation of duties enforced in vendor and payment workflows", (3, "no"), (3, "yes")),
    ("IA-04", "identity_access", "Detect", "Access logs of financial systems reviewed at least monthly", (1, "no"), (3, "yes")),
    ("OR-01", "operational_resilience", "Respond", "Incident response plan for financial systems tested every year", (3, "yes"), (2, "no")),
    ("OR-02", "operational_resilience", "Recover", "Recovery time objectives defined and restores tested", (3, "yes"), (3, "no")),
    ("OR-03", "operational_resilience", "Detect", "Security event monitoring with alerts on financial systems", (2, "no"), (3, "yes")),
]
CONTROL_FIELDS = ["domain", "control_id", "control", "rating", "evidence", "nist_csf_function"]


def write_controls() -> None:
    for name, column in (("controls_template.csv", None), ("controls_2026q1.csv", 4), ("controls_2026q3.csv", 5)):
        with open(HERE / name, "w", newline="", encoding="utf-8") as fh:
            writer = csv.writer(fh)
            writer.writerow(CONTROL_FIELDS)
            for c in CONTROLS:
                rating, evidence = c[column] if column else ("", "")
                writer.writerow([c[1], c[0], c[3], rating, evidence, c[2]])
    weights = {"framework_implementation": 2, "data_privacy": 1.5, "cloud_governance": 1,
               "regulatory_compliance": 1, "employee_awareness": 1, "vendor_risk": 1,
               "identity_access": 2, "operational_resilience": 1.5}
    with open(HERE / "weights_example.json", "w", encoding="utf-8") as fh:
        json.dump(weights, fh, indent=2)
        fh.write("\n")


USERS = {
    "a.chowdhury": "ap_manager", "m.rahman": "ap_manager", "l.fischer": "ap_manager",
    "s.lee": "ap_clerk", "p.gomez": "ap_clerk", "r.ahmed": "ap_clerk", "e.wilson": "ap_clerk",
    "n.kim": "ap_clerk", "d.brooks": "vendor_admin", "j.ortiz": "vendor_admin",
    "h.silva": "accountant", "b.osei": "accountant", "c.murphy": "accountant", "f.haque": "accountant",
    "y.tanaka": "payroll_officer", "g.martin": "payroll_officer", "t.nguyen": "analyst",
    "v.costa": "analyst", "i.novak": "analyst", "o.adeyemi": "analyst", "u.schmidt": "analyst",
    "k.patel": "it_admin", "w.zhang": "it_admin", "z.karim": "controller",
}
GRANT_TIME = datetime(2026, 8, 20, 10, 2)  # injected: s.lee is granted ap_manager and keeps it
SKIP = {("s.lee", date(2026, 8, 20)), ("t.nguyen", date(2026, 8, 4)), ("d.brooks", date(2026, 9, 22)),
        ("a.chowdhury", date(2026, 9, 8)), ("j.ortiz", date(2026, 9, 10))}


def role_of(user: str, when: datetime) -> str:
    return "ap_manager" if user == "s.lee" and when >= GRANT_TIME else USERS[user]


def write_access_log() -> None:
    rng = random.Random(2026)
    ips = {}
    for k, user in enumerate(USERS):
        vpn = f"172.16.5.{k + 10}" if rng.random() < 0.4 else None
        ips[user] = (f"10.20.{k // 8}.{k + 21}", vpn)
    events, pending, counter = [], [], {"pay": 1000, "inv": 5000, "je": 300, "ven": 2000}
    sessions_seen = {u: 0 for u in USERS}

    def add(when, user, action, resource, result="success", ip=None, role=None):
        events.append([when, user, action, resource, result, role or role_of(user, when), ip])

    def next_id(kind, prefix):
        counter[kind] += 1
        return f"{prefix}-{counter[kind]}"

    day = date(2026, 7, 1)
    while day <= date(2026, 9, 30):
        if day.weekday() < 5:
            starts = []
            for user in USERS:
                dormant = user == "j.ortiz" and date(2026, 7, 15) <= day < date(2026, 9, 10)
                if (user, day) in SKIP or dormant or rng.random() > 0.6:
                    continue
                starts.append((datetime.combine(day, time(8)) + timedelta(minutes=rng.randint(0, 480)), user))
            for t, user in sorted(starts):
                primary, vpn = ips[user]
                n = sessions_seen[user]
                ip = vpn if vpn and (n == 1 or (n > 1 and rng.random() < 0.3)) else primary
                sessions_seen[user] += 1
                if rng.random() < 0.04:
                    add(t, user, "login", "auth:portal", "failure", ip)
                    t += timedelta(minutes=1)
                add(t, user, "login", "auth:portal", ip=ip)
                role = USERS[user]
                for _ in range(rng.randint(1, 3)):
                    t += timedelta(minutes=rng.randint(1, 12))
                    choice = rng.random()
                    if role == "ap_clerk":
                        if choice < 0.4:
                            pay = next_id("pay", "PAY")
                            pending.append((t, pay))
                            add(t, user, "create_payment", f"payment:{pay}", ip=ip)
                        elif choice < 0.7:
                            add(t, user, "create_invoice", f"invoice:{next_id('inv', 'INV')}", ip=ip)
                        else:
                            add(t, user, "view", f"payment:PAY-{rng.randint(1001, counter['pay'] + 1)}", ip=ip)
                    elif role in ("ap_manager", "controller"):
                        ready = [p for p in pending if p[0] < t]
                        if ready and choice < 0.7:
                            pending.remove(ready[0])
                            add(t, user, "approve_payment", f"payment:{ready[0][1]}", ip=ip)
                        elif role == "controller" and choice < 0.85:
                            add(t, user, "post_journal", f"journal:{next_id('je', 'JE')}", ip=ip)
                        else:
                            add(t, user, "view", f"report:AP-AGING-{day.isoformat()}", ip=ip)
                    elif role == "vendor_admin":
                        vendor = f"vendor:V-{rng.randint(2001, counter['ven'] + 1)}"
                        if choice < 0.08:
                            add(t, user, "create_vendor", f"vendor:{next_id('ven', 'V')}", ip=ip)
                        elif choice < 0.5:
                            add(t, user, "update_vendor", vendor, ip=ip)
                        else:
                            add(t, user, "view", vendor, ip=ip)
                    elif role == "accountant":
                        if choice < 0.4:
                            add(t, user, "post_journal", f"journal:{next_id('je', 'JE')}", ip=ip)
                        elif choice < 0.7:
                            add(t, user, "view", f"report:GL-{day.isoformat()}", ip=ip)
                        else:
                            add(t, user, "export_report", f"report:TB-{day.strftime('%Y-%m')}", ip=ip)
                    elif role == "payroll_officer":
                        period = f"payroll:{day.strftime('%Y-%m')}"
                        add(t, user, "update_payroll" if choice < 0.3 else "view", period, ip=ip)
                    elif role == "analyst":
                        action = "export_report" if choice < 0.4 else "view"
                        add(t, user, action, f"report:KPI-{rng.randint(1, 40)}", ip=ip)
                    else:  # it_admin
                        target = rng.choice(list(USERS))
                        add(t, user, "reset_password" if choice < 0.2 else "view", f"user:{target}", ip=ip)
                add(t + timedelta(minutes=rng.randint(1, 5)), user, "logout", "auth:portal", ip=ip)
        day += timedelta(days=1)

    inject(add, ips)
    events.sort(key=lambda e: e[0])
    with open(HERE / "access_log.csv", "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["timestamp", "user", "action", "resource", "result", "role", "ip"])
        for e in events:
            writer.writerow([e[0].isoformat()] + e[1:])


def inject(add, ips) -> None:
    """Issues accessaudit should find."""
    d = datetime
    # 1. password guessing that succeeds, and one that does not
    for i in range(7):
        add(d(2026, 8, 4, 11, 2) + timedelta(seconds=40 * i), "t.nguyen", "login", "auth:portal", "failure", "203.0.113.45")
    add(d(2026, 8, 4, 11, 7), "t.nguyen", "login", "auth:portal", ip="203.0.113.45")
    add(d(2026, 8, 4, 11, 9), "t.nguyen", "export_report", "report:KPI-7", ip="203.0.113.45")
    for i in range(6):
        add(d(2026, 9, 13, 3, 12) + timedelta(seconds=50 * i), "admin", "login", "auth:portal", "failure", "198.51.100.23", role="unknown")
    # 2. off-hours sensitive actions
    add(d(2026, 8, 14, 15, 0), "p.gomez", "create_payment", "payment:PAY-9001", ip=ips["p.gomez"][0])
    add(d(2026, 8, 16, 2, 11), "m.rahman", "login", "auth:portal", ip=ips["m.rahman"][0])
    add(d(2026, 8, 16, 2, 13), "m.rahman", "approve_payment", "payment:PAY-9001", ip=ips["m.rahman"][0])
    add(d(2026, 9, 3, 22, 38), "h.silva", "login", "auth:portal", ip=ips["h.silva"][0])
    add(d(2026, 9, 3, 22, 41), "h.silva", "post_journal", "journal:JE-9050", ip=ips["h.silva"][0])
    # 3. dormant account changes vendor bank details
    add(d(2026, 9, 10, 9, 12), "j.ortiz", "login", "auth:portal", ip=ips["j.ortiz"][0])
    add(d(2026, 9, 10, 9, 15), "j.ortiz", "change_bank_details", "vendor:V-2044", ip=ips["j.ortiz"][0])
    # 4. privilege grant, then the same user approves a payment she created
    add(d(2026, 8, 20, 9, 31), "s.lee", "login", "auth:portal", ip=ips["s.lee"][0])
    add(d(2026, 8, 20, 9, 40), "s.lee", "create_payment", "payment:PAY-9100", ip=ips["s.lee"][0])
    add(GRANT_TIME, "k.patel", "grant_role", "user:s.lee", ip=ips["k.patel"][0])
    add(d(2026, 8, 20, 10, 21), "s.lee", "approve_payment", "payment:PAY-9100", ip=ips["s.lee"][0])
    # 5. vendor admin creates a vendor and approves a payment the same day
    add(d(2026, 9, 22, 11, 0), "r.ahmed", "create_payment", "payment:PAY-9200", ip=ips["r.ahmed"][0])
    add(d(2026, 9, 22, 14, 2), "d.brooks", "login", "auth:portal", ip=ips["d.brooks"][0])
    add(d(2026, 9, 22, 14, 5), "d.brooks", "create_vendor", "vendor:V-3090", ip=ips["d.brooks"][0])
    add(d(2026, 9, 22, 14, 40), "d.brooks", "approve_payment", "payment:PAY-9200", ip=ips["d.brooks"][0])
    # 6. approval from an address the user never used before
    add(d(2026, 9, 8, 13, 28), "a.chowdhury", "login", "auth:portal", ip="192.0.2.77")
    add(d(2026, 9, 8, 13, 30), "a.chowdhury", "approve_payment", "payment:PAY-9300", ip="192.0.2.77")


if __name__ == "__main__":
    write_controls()
    write_access_log()
    print("wrote example files to", HERE)
