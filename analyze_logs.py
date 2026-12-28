"""Triage events by asset. Usage: python analyze_logs.py [input.csv] [output_folder]"""
import csv, sys

FIELDS = ["event_id", "asset", "service", "severity", "event_type", "decision"]
LABELS = ["likely_false_positive", "investigate", "priority_investigation"]

def classify(r):
    if r["severity"] == "high":
        return "priority_investigation", "High severity"
    if r["event_type"] == "access_denied" and r["decision"] == "allow":
        return "investigate", "Conflict: event says access denied but decision is allow"
    if r["severity"] == "low" and r["decision"] == "allow":
        return "likely_false_positive", "Low severity and allowed, no conflict"
    return "investigate", "Not enough evidence to dismiss"

def write(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=rows[0].keys())
        w.writeheader(); w.writerows(rows)

src = sys.argv[1] if len(sys.argv) > 1 else "input/practice-data.csv"
out = sys.argv[2] if len(sys.argv) > 2 else "output"
known = {r["asset"] for r in csv.DictReader(open("baseline/asset_register.csv"))}
allowed = {"severity": {"low", "medium", "high"}, "decision": {"allow", "deny", "review"}}
good, bad, seen = [], [], set()
rows = list(csv.DictReader(open(src, encoding="utf-8-sig")))
for r in rows:
    problems = [f"missing {k}" for k in FIELDS if not (r.get(k) or "").strip()]
    if r["asset"] and r["asset"] not in known:
        problems.append(f"unknown asset {r['asset']}")
    for k, values in allowed.items():
        if r[k] and r[k] not in values:
            problems.append(f"invalid {k} {r[k]}")
    if r["event_id"] in seen:
        problems.append("duplicate event_id")
    seen.add(r["event_id"])
    if problems:
        bad.append(f"{r['event_id']}: " + "; ".join(problems))
    else:
        label, reason = classify(r)
        good.append({**r, "classification": label, "reason": reason})
good.sort(key=lambda r: (r["asset"], r["event_id"]))
if good:
    write(f"{out}/log_analysis.csv", good)
    summary = []
    for a in sorted(known):
        ev = [r for r in good if r["asset"] == a]
        summary.append({"asset": a, "total_alerts": len(ev),
                        **{l: sum(r["classification"] == l for r in ev) for l in LABELS}})
    write(f"{out}/asset_summary.csv", summary)
print(f"records={len(rows)} accepted={len(good)} rejected={len(bad)}")
for l in LABELS:
    print(f"{l}={sum(r['classification'] == l for r in good)}")
for b in bad:
    print("REJECTED", b)
