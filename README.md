# cloud-finguard

Assess and monitor the security controls that protect financial data in
cloud-based accounting and business systems. One tool turns a controls
self-assessment into a repeatable readiness score with a prioritized gap list;
the other reviews access logs from financial systems for patterns that need a
reviewer's attention.

Two command-line tools and a Python API. No dependencies beyond Python.

| Tool | What it does |
|---|---|
| `controlscore` | Scores a controls assessment (ratings 1-5 plus evidence yes/no) per domain and per NIST CSF 2.0 Function, computes a weighted readiness index, ranks gaps, and compares two assessments |
| `accessaudit` | Flags failed-login bursts, off-hours sensitive actions, dormant accounts, privilege changes followed by sensitive actions, segregation-of-duties conflicts and new IP addresses in an access log |

## Install

```
pip install git+https://github.com/rishaalam43/cloud-finguard
```

## controlscore

Input is a CSV with one row per control: `domain`, `control_id`, `control`,
`rating` (1-5), `evidence` (`yes`/`no`) and an optional `nist_csf_function`
(Govern, Identify, Protect, Detect, Respond or Recover). Controls are mapped to
a CSF 2.0 Function only, not to subcategories. `examples/controls_template.csv`
lists 30 controls across eight domains with the rating and evidence columns
left blank for you to fill in; a blank rating means "not assessed".

```
controlscore examples/controls_2026q3.csv --compare examples/controls_2026q1.csv
```

```
readiness index: 2.84 / 5   (weights: equal)
controls scored: 30, without evidence: 8, not assessed: 0

domain                    controls  mean  evidence  score  weight
framework_implementation         4  3.50       75%   3.25   0.125
data_privacy                     4  3.50       75%   3.25   0.125
cloud_governance                 4  3.00       75%   2.75   0.125
regulatory_compliance            4  3.25      100%   3.25   0.125
employee_awareness               3  3.33       67%   3.00   0.125
vendor_risk                      4  2.25       50%   1.75   0.125
identity_access                  4  3.50      100%   3.50   0.125
operational_resilience           3  2.67       33%   2.00   0.125

NIST CSF 2.0 function  controls  score
Govern                        9   2.78
Identify                      4   3.25
Protect                      10   3.10
Detect                        3   2.33
Respond                       2   2.00
Recover                       2   3.00

gaps: 9 controls with effective rating below 3 (top 9 by priority)
priority  id     rating  evidence  domain / control
   0.500  CG-02       2        no  cloud_governance: Cloud configuration monitored against an approved baseline
   0.500  DP-04       2        no  data_privacy: Data loss prevention on bulk exports of ledgers and customer records
   0.500  OR-01       2        no  operational_resilience: Incident response plan for financial systems tested every year
   0.500  VR-03       2        no  vendor_risk: Vendor accounts reviewed and revoked at contract end
   0.500  VR-04       2        no  vendor_risk: Critical vendors reassessed at least annually
   0.375  EA-03       3        no  employee_awareness: Payment-fraud and invoice-redirection procedures known to AP staff
   0.375  FI-04       3        no  framework_implementation: Inventory of cloud and on-premises assets holding financial data
   0.375  OR-02       3        no  operational_resilience: Recovery time objectives defined and restores tested
   0.375  VR-01       2       yes  vendor_risk: Security assessment before onboarding vendors with access to financial data

change since examples/controls_2026q1.csv

domain                    previous  current  change
framework_implementation      2.00     3.25   +1.25
data_privacy                  2.50     3.25   +0.75
cloud_governance              2.25     2.75   +0.50
regulatory_compliance         2.75     3.25   +0.50
employee_awareness            1.00     3.00   +2.00
vendor_risk                   1.50     1.75   +0.25
identity_access               2.00     3.50   +1.50
operational_resilience        2.33     2.00   -0.33
readiness index               2.04     2.84   +0.80
```

How the numbers are made:

- **Evidence penalty.** A control rated without documented evidence counts one
  point lower (never below 1); `mean` is the raw mean rating, `score` is the
  mean after the penalty. Change it with `--evidence-penalty`.
- **Readiness index.** Weighted mean of domain scores on the 1-5 scale. Weights
  are normalized over the domains present in the assessment.
- **Gaps.** Controls whose effective rating is below 3 (`--gap-below`), ranked by
  domain weight x (5 - effective rating), so low-rated controls in high-weight
  domains come first. `--top` sets how many are printed.

Weights (`--weights`):

- `equal` (default): every domain counts the same.
- `alam2023`: derived from the standardized regression coefficients reported
  in Alam & Akter (2023) for five predictors of financial data protection:
  cybersecurity framework implementation 0.29, data privacy controls 0.24, cloud
  accounting adoption 0.21 (mapped here to `cloud_governance`), regulatory
  compliance 0.18 and employee cybersecurity awareness 0.15, normalized to sum
  to 1. **The other three domains (`vendor_risk`, `identity_access`,
  `operational_resilience`) get zero weight under this preset**; their gaps are
  still listed but rank last. That is why equal weights are the default.
- a JSON file of `{"domain": weight}`, e.g. `examples/weights_example.json`;
  domains missing from the file get zero weight.

```
controlscore examples/controls_2026q3.csv --weights alam2023 --top 5 --fail-below 3.5
```

```
readiness index: 3.12 / 5   (weights: alam2023)
controls scored: 30, without evidence: 8, not assessed: 0

domain                    controls  mean  evidence  score  weight
framework_implementation         4  3.50       75%   3.25   0.271
data_privacy                     4  3.50       75%   3.25   0.224
cloud_governance                 4  3.00       75%   2.75   0.196
regulatory_compliance            4  3.25      100%   3.25   0.168
employee_awareness               3  3.33       67%   3.00   0.140
vendor_risk                      4  2.25       50%   1.75   0.000
identity_access                  4  3.50      100%   3.50   0.000
operational_resilience           3  2.67       33%   2.00   0.000

NIST CSF 2.0 function  controls  score
Govern                        9   2.78
Identify                      4   3.25
Protect                      10   3.10
Detect                        3   2.33
Respond                       2   2.00
Recover                       2   3.00

gaps: 9 controls with effective rating below 3 (top 5 by priority)
priority  id     rating  evidence  domain / control
   0.897  DP-04       2        no  data_privacy: Data loss prevention on bulk exports of ledgers and customer records
   0.813  FI-04       3        no  framework_implementation: Inventory of cloud and on-premises assets holding financial data
   0.785  CG-02       2        no  cloud_governance: Cloud configuration monitored against an approved baseline
   0.421  EA-03       3        no  employee_awareness: Payment-fraud and invoice-redirection procedures known to AP staff
   0.000  OR-01       2        no  operational_resilience: Incident response plan for financial systems tested every year
```

The index is below 3.5, so `--fail-below 3.5` returns exit status 1. `--json`
prints the full report. Running on the blank template returns status 2 with
`error: no rated controls`. (The example assessments are synthetic.)

## accessaudit

Input is a CSV with `timestamp` (ISO 8601), `user`, `action`, `resource`,
`result` (`success`/`failure`), `role` and `ip`. Resources are written as
`category:id`, e.g. `payment:PAY-1001`. A *sensitive action* is a successful,
non-read action (not `view`, `login` or `logout`) on a sensitive category:
`payment`, `vendor`, `bank_account`, `payroll` or `journal` by default
(`--sensitive`).

| Rule | Flags | Severity |
|---|---|---|
| `failed_login_burst` | 5 or more failed logins by one user within 10 minutes (`--burst-count`, `--burst-minutes`) | high if a successful login follows within the window, else medium |
| `off_hours_sensitive` | sensitive action outside 07:00-19:00 Monday-Friday (`--business-hours`) | medium |
| `dormant_account` | no activity for 30 days (`--dormant-days`), then a sensitive action within 24 hours of returning | high |
| `privilege_then_sensitive` | a `grant_role` / `change_role` / `add_role` event on `user:<name>`, or a change in that user's `role` column, followed by a sensitive action by that user within 60 minutes (`--privilege-window`) | high |
| `sod_conflict` | one user performs `create_payment` and `approve_payment`, or `create_vendor` and `approve_payment`, on the same resource or on the same calendar day | high |
| `new_ip_sensitive` | sensitive action from an IP address the user first used in the previous 24 hours, once the user has at least 20 earlier events (`--ip-baseline`) | low |

```
accessaudit examples/access_log.csv --fail-on high
```

```
events: 3749 from 25 users, 2026-07-01 08:12 to 2026-09-30 16:07
findings: 9  (high 5, medium 3, low 1)

rule                        high  medium  low
dormant_account                1       0    0
failed_login_burst             1       1    0
new_ip_sensitive               0       0    1
off_hours_sensitive            0       2    0
privilege_then_sensitive       1       0    0
sod_conflict                   2       0    0

severity  time              user         rule                      detail
high      2026-08-04 11:02  t.nguyen     failed_login_burst        7 failed logins from 203.0.113.45; then a successful login [auth:portal]
high      2026-08-20 10:21  s.lee        privilege_then_sensitive  approve_payment 19 min after grant_role by k.patel [payment:PAY-9100]
high      2026-08-20 10:21  s.lee        sod_conflict              create_payment (payment:PAY-9100) and approve_payment by one user, same resource [payment:PAY-9100]
high      2026-09-10 09:15  j.ortiz      dormant_account           change_bank_details after 57 days without activity [vendor:V-2044]
high      2026-09-22 14:40  d.brooks     sod_conflict              create_vendor (vendor:V-3090) and approve_payment by one user, same day [payment:PAY-9200]
medium    2026-08-16 02:13  m.rahman     off_hours_sensitive       approve_payment on Sunday at 02:13 [payment:PAY-9001]
medium    2026-09-03 22:41  h.silva      off_hours_sensitive       post_journal on Thursday at 22:41 [journal:JE-9050]
medium    2026-09-13 03:12  admin        failed_login_burst        6 failed logins from 198.51.100.23 [auth:portal]
low       2026-09-08 13:30  a.chowdhury  new_ip_sensitive          approve_payment from new IP 192.0.2.77 [payment:PAY-9300]
```

High findings exist, so `--fail-on high` returns exit status 1 (`--fail-on
medium` or `low` also count everything more severe). `--json` prints the
summary, per-rule counts and findings. The example log is synthetic: three
months of routine activity by 24 fictional users with nine issues injected by
`examples/make_examples.py`; on this file the rules return exactly those nine
and nothing else. That shows the rules work as written, not how many false
positives they would raise on real logs.

## Python API

```python
from cloudfinguard import Rules, audit, load_weights, read_assessment, read_log, score

report = score(read_assessment("examples/controls_2026q3.csv"), weights=load_weights("alam2023"))
print(round(report["readiness_index"], 2), report["gaps"][0]["control_id"])   # 3.12 DP-04

findings = audit(read_log("examples/access_log.csv"), Rules(dormant_days=45))["findings"]
```

`compare(previous_report, current_report)` gives the per-domain change between
two `score()` results.

## Limits

- `controlscore` is only as good as the self-assessment behind it. Ratings are
  ordinal judgments; averaging them, and the one-point evidence penalty, are
  conventions chosen for transparency, not a validated measurement model.
- The `alam2023` weights reuse coefficients from one survey study as relative
  importance weights. They cover five of the eight domains, were estimated for
  a different purpose (explaining variance in financial data protection), and
  may not transfer to a given organization.
- The NIST CSF 2.0 mapping is at the Function level only and is the author's
  own assignment for the template controls; it is not an official crosswalk
  and the tool does not assess conformance to the framework.
- `accessaudit` rules are fixed heuristics over one log file. They do not learn
  per-user baselines, resolve time zones (timestamps are taken as local
  business time), know about holidays, or link payments to the vendors they pay;
  the vendor-and-payment SoD rule therefore uses "same calendar day" as a proxy.
- Action names (`create_payment`, `approve_payment`, `grant_role`, ...) must be
  mapped from your system's own event names before use.
- The example data are synthetic; no detection rate on real logs has been
  measured.

## Research context

Alam and Akter (2023) studied cloud-based accounting systems and cybersecurity
frameworks for financial data protection in emerging economies. With 250 valid
responses, their model explained 58% of the variance in financial data
protection, with cybersecurity framework implementation as the strongest
predictor, and it identified employee training, vendor security assessment and
access-log review as the weakest-rated areas. Uddin and Alam (2024), writing on hybrid
cloud security and compliance in U.S. enterprises, found that governance
effectiveness, operational resilience, and identity and access management
explained 71.6% of the variance in cybersecurity preparedness among 312
professionals.

`controlscore` turns that evidence into a repeatable assessment: its domains
cover the factors named in both studies, and the `alam2023` preset uses
the 2023 coefficients as weights. `accessaudit` automates access-log review,
one of the weakest-rated areas the 2023 study found. See also the sibling repository
[txn-sentinel](https://github.com/rishaalam43/txn-sentinel).

- Alam, R., & Akter, M. S. (2023). Cloud-based accounting systems and cybersecurity frameworks for financial data protection in emerging economies: A meta-analysis. *International Journal of Business and Economics Insights, 3*(4), 26–64. https://doi.org/10.63125/zb0h3n85
- Uddin, H. M. M., & Alam, R. (2024). Hybrid cloud security and compliance in U.S. enterprises: Addressing data privacy risks and governance challenges. *American Journal of Scholarly Research and Innovation, 3*(1), 153–197. https://doi.org/10.63125/qcy0cj46

## Development

```
pip install -e . pytest
pytest
```

`python examples/make_examples.py` regenerates the example files (seeded).

MIT License.
