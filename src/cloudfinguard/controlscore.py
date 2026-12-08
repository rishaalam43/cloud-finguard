"""controlscore - cybersecurity readiness scoring for controls that protect financial data.

Reads a controls self-assessment for a cloud-based accounting or business system
(one row per control, rated 1-5, with a yes/no flag for documented evidence) and
reports a score per domain, a score per NIST CSF 2.0 Function, a weighted
readiness index on the same 1-5 scale, and a prioritized list of control gaps.

Scoring rules:
- A control without documented evidence counts `penalty` points lower
  (default 1.0, never below 1). This is its effective rating.
- A domain score is the mean effective rating of its rated controls.
  Controls with a blank rating are "not assessed" and are left out.
- The readiness index is the weighted mean of domain scores. Weights are
  normalized over the domains present in the assessment.
- A gap is a control whose effective rating is below `gap_below` (default 3).
  Gap priority = domain weight x (5 - effective rating), so low-rated controls
  in high-weight domains come first.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from typing import Dict, List, Optional

DOMAINS = ("framework_implementation", "data_privacy", "cloud_governance", "regulatory_compliance",
           "employee_awareness", "vendor_risk", "identity_access", "operational_resilience")
CSF_FUNCTIONS = ("Govern", "Identify", "Protect", "Detect", "Respond", "Recover")

# Standardized coefficients for five predictors of financial data protection reported in
# Alam & Akter (2023); "cloud accounting adoption" is mapped to cloud_governance. The other
# three domains get zero weight under this preset.
ALAM2023 = {"framework_implementation": 0.29, "data_privacy": 0.24, "cloud_governance": 0.21,
            "regulatory_compliance": 0.18, "employee_awareness": 0.15}
REQUIRED = ("domain", "control_id", "control", "rating", "evidence")


def read_assessment(path: str) -> List[Dict]:
    """Read a controls assessment CSV. Rows with a blank rating are kept with rating None."""
    with open(path, newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        missing = [c for c in REQUIRED if c not in (reader.fieldnames or [])]
        if missing:
            raise ValueError(f"columns not found in {path}: {missing}")
        controls = []
        for line, row in enumerate(reader, start=2):
            rating_text = (row["rating"] or "").strip()
            evidence = (row["evidence"] or "").strip().lower()
            function = (row.get("nist_csf_function") or "").strip().capitalize()
            if rating_text:
                try:
                    rating: Optional[float] = float(rating_text)
                except ValueError:
                    raise ValueError(f"{path} line {line}: rating {rating_text!r} is not a number") from None
                if not 1 <= rating <= 5:
                    raise ValueError(f"{path} line {line}: rating must be between 1 and 5")
                if evidence not in ("yes", "no"):
                    raise ValueError(f"{path} line {line}: evidence must be yes or no")
            else:
                rating = None
            if function and function not in CSF_FUNCTIONS:
                raise ValueError(f"{path} line {line}: unknown NIST CSF function {function!r}")
            controls.append({"domain": row["domain"].strip(), "control_id": row["control_id"].strip(),
                             "control": row["control"].strip(), "rating": rating,
                             "evidence": evidence or None, "nist_csf_function": function or None})
    if not controls:
        raise ValueError(f"{path} has no controls")
    return controls


def load_weights(spec: str = "equal") -> Optional[Dict[str, float]]:
    """Resolve a weights spec: 'equal' (returns None), 'alam2023', or a JSON file of
    {domain: weight}. Domains missing from a file get weight 0."""
    if spec == "equal":
        return None
    if spec == "alam2023":
        return dict(ALAM2023)
    with open(spec, encoding="utf-8") as fh:
        raw = json.load(fh)
    if not isinstance(raw, dict) or not raw:
        raise ValueError(f"{spec} must hold a JSON object of domain: weight")
    weights = {}
    for domain, value in raw.items():
        if not isinstance(value, (int, float)) or value < 0:
            raise ValueError(f"weight for {domain!r} must be a non-negative number")
        weights[domain] = float(value)
    return weights


def effective_rating(rating: float, evidence: str, penalty: float = 1.0) -> float:
    """Rating after the missing-evidence penalty, floored at 1."""
    return max(1.0, rating - penalty) if evidence == "no" else rating


def score(controls: List[Dict], weights: Optional[Dict[str, float]] = None,
          penalty: float = 1.0, gap_below: float = 3.0) -> Dict:
    """Domain scores, CSF function scores, readiness index and prioritized gaps."""
    rated = [c for c in controls if c["rating"] is not None]
    if not rated:
        raise ValueError("no rated controls (fill in the rating and evidence columns)")
    by_domain: Dict[str, List[Dict]] = {}
    for c in rated:
        c = dict(c, effective=effective_rating(c["rating"], c["evidence"], penalty))
        by_domain.setdefault(c["domain"], []).append(c)

    raw = {d: 1.0 for d in by_domain} if weights is None else {d: weights.get(d, 0.0) for d in by_domain}
    total = sum(raw.values())
    if total <= 0:
        raise ValueError("no assessed domain has a positive weight")
    norm = {d: w / total for d, w in raw.items()}

    domains, gaps = [], []
    for d, items in by_domain.items():
        domain_score = sum(c["effective"] for c in items) / len(items)
        domains.append({"domain": d, "controls": len(items),
                        "mean_rating": sum(c["rating"] for c in items) / len(items),
                        "evidence_rate": sum(c["evidence"] == "yes" for c in items) / len(items),
                        "score": domain_score, "weight": norm[d]})
        for c in items:
            if c["effective"] < gap_below:
                gaps.append({"control_id": c["control_id"], "domain": d, "control": c["control"],
                             "rating": c["rating"], "evidence": c["evidence"],
                             "effective": c["effective"], "weight": norm[d],
                             "priority": norm[d] * (5 - c["effective"])})
    order = {d: i for i, d in enumerate(DOMAINS)}
    domains.sort(key=lambda r: (order.get(r["domain"], len(order)), r["domain"]))
    gaps.sort(key=lambda g: (-g["priority"], g["effective"], g["control_id"]))

    functions = []
    for f in CSF_FUNCTIONS:
        effs = [effective_rating(c["rating"], c["evidence"], penalty)
                for c in rated if c["nist_csf_function"] == f]
        if effs:
            functions.append({"function": f, "controls": len(effs), "score": sum(effs) / len(effs)})

    return {"readiness_index": sum(r["weight"] * r["score"] for r in domains),
            "controls_scored": len(rated), "not_assessed": len(controls) - len(rated),
            "without_evidence": sum(c["evidence"] == "no" for c in rated),
            "evidence_penalty": penalty, "gap_below": gap_below,
            "domains": domains, "functions": functions, "gaps": gaps}


def compare(previous: Dict, current: Dict) -> Dict:
    """Change per domain and in the readiness index between two score() reports."""
    prev = {r["domain"]: r["score"] for r in previous["domains"]}
    cur = {r["domain"]: r["score"] for r in current["domains"]}
    names = [r["domain"] for r in current["domains"]] + [d for d in prev if d not in cur]
    rows = []
    for d in names:
        p, c = prev.get(d), cur.get(d)
        rows.append({"domain": d, "previous": p, "current": c,
                     "change": None if p is None or c is None else c - p})
    return {"domains": rows, "previous_index": previous["readiness_index"],
            "current_index": current["readiness_index"],
            "index_change": current["readiness_index"] - previous["readiness_index"]}


def _fmt(value: Optional[float], spec: str) -> str:
    return "-" if value is None else format(value, spec)


def render(report: Dict, weights_name: str, top: int = 10) -> str:
    w = max(len("domain"), *(len(r["domain"]) for r in report["domains"]))
    lines = [f"readiness index: {report['readiness_index']:.2f} / 5   (weights: {weights_name})",
             f"controls scored: {report['controls_scored']}, without evidence: "
             f"{report['without_evidence']}, not assessed: {report['not_assessed']}", "",
             f"{'domain':<{w}}  controls  mean  evidence  score  weight"]
    for r in report["domains"]:
        lines.append(f"{r['domain']:<{w}}  {r['controls']:>8}  {r['mean_rating']:>4.2f}  "
                     f"{r['evidence_rate']:>8.0%}  {r['score']:>5.2f}  {r['weight']:>6.3f}")
    if report["functions"]:
        lines += ["", "NIST CSF 2.0 function  controls  score"]
        for f in report["functions"]:
            lines.append(f"{f['function']:<21}  {f['controls']:>8}  {f['score']:>5.2f}")
    gaps = report["gaps"][:top]
    lines += ["", f"gaps: {len(report['gaps'])} controls with effective rating below "
                  f"{report['gap_below']:g}" + (f" (top {len(gaps)} by priority)" if gaps else "")]
    if gaps:
        lines.append("priority  id     rating  evidence  domain / control")
        for g in gaps:
            lines.append(f"{g['priority']:>8.3f}  {g['control_id']:<5}  {g['rating']:>6g}  "
                         f"{g['evidence']:>8}  {g['domain']}: {g['control']}")
    return "\n".join(lines)


def render_compare(change: Dict, previous_path: str) -> str:
    w = max(len("readiness index"), *(len(r["domain"]) for r in change["domains"]))
    lines = [f"change since {previous_path}", "",
             f"{'domain':<{w}}  previous  current  change"]
    for r in change["domains"]:
        lines.append(f"{r['domain']:<{w}}  {_fmt(r['previous'], '>8.2f')}  "
                     f"{_fmt(r['current'], '>7.2f')}  {_fmt(r['change'], '>+6.2f')}")
    lines.append(f"{'readiness index':<{w}}  {change['previous_index']:>8.2f}  "
                 f"{change['current_index']:>7.2f}  {change['index_change']:>+6.2f}")
    return "\n".join(lines)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="controlscore", description=__doc__.split("\n\n")[0])
    p.add_argument("assessment", help="controls assessment CSV")
    p.add_argument("--weights", default="equal",
                   help="'equal' (default), 'alam2023', or a JSON file of domain weights")
    p.add_argument("--compare", metavar="PREVIOUS", help="earlier assessment CSV to compare with")
    p.add_argument("--evidence-penalty", type=float, default=1.0,
                   help="points deducted when evidence is 'no' (default 1.0)")
    p.add_argument("--gap-below", type=float, default=3.0,
                   help="effective rating below which a control is a gap (default 3)")
    p.add_argument("--top", type=int, default=10, help="gaps to print (default 10)")
    p.add_argument("--json", action="store_true")
    p.add_argument("--fail-below", type=float, metavar="X",
                   help="exit with status 1 when the readiness index is below X")
    args = p.parse_args(argv)
    try:
        weights = load_weights(args.weights)
        report = score(read_assessment(args.assessment), weights, args.evidence_penalty, args.gap_below)
        change = None
        if args.compare:
            previous = score(read_assessment(args.compare), weights, args.evidence_penalty, args.gap_below)
            change = compare(previous, report)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(dict(report, weights=args.weights, comparison=change), indent=2))
    else:
        print(render(report, args.weights, args.top))
        if change:
            print("\n" + render_compare(change, args.compare))
    if args.fail_below is not None and report["readiness_index"] < args.fail_below:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
