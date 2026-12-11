"""Score the four tools against the verified ground truth.
Detection = at least one security finding in the vulnerable file of a pair (TP), else FN.
False positive = at least one security finding in the safe file of a pair (FP).
Usage: python3 score.py <results-dir>"""
import csv
import json
import os
import re
import sys
import xml.etree.ElementTree as ET

from pairs import PAIRS

RES = sys.argv[1]
RAW = os.path.join(RES, "raw")
FILE_RE = re.compile(r"(?:^|[/.$:])([VS])(\d{2})[A-Z][A-Za-z]*(?:\.java)?(?:\$|$)")
TOOLS = ["SonarQube", "SpotBugs+FindSecBugs", "PMD", "Semgrep"]


def pair_of(location):
    base = location.replace("\\", "/").split("/")[-1].split(":")[-1]
    base = base.split("$")[0]
    if "." in base and not base.endswith(".java"):
        base = base.split(".")[-1]
    match = re.match(r"^([VS])(\d{2})[A-Z]", base)
    return (match.group(1), match.group(2)) if match else (None, None)


def strip_ns(root):
    for el in root.iter():
        if "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]
    return root


findings, status = [], {}


def add(tool, location, rule, relevant, detail=""):
    variant, pid = pair_of(location)
    findings.append({"tool": tool, "pair": pid or "-", "variant": variant or "-", "rule": rule,
                     "security": relevant, "file": location.split("/")[-1], "detail": detail})


# SpotBugs with FindSecBugs
path = os.path.join(RAW, "spotbugsXml.xml")
if os.path.exists(path):
    root = strip_ns(ET.parse(path).getroot())
    for bug in root.iter("BugInstance"):
        cls = bug.find("Class")
        location = cls.get("classname", "") if cls is not None else ""
        add("SpotBugs+FindSecBugs", location, bug.get("type"), bug.get("category") == "SECURITY",
            f"priority {bug.get('priority')}")
    status["SpotBugs+FindSecBugs"] = "ok"
else:
    status["SpotBugs+FindSecBugs"] = "missing output"

# PMD
path = os.path.join(RAW, "pmd.xml")
if os.path.exists(path):
    root = strip_ns(ET.parse(path).getroot())
    for file_el in root.iter("file"):
        for violation in file_el.iter("violation"):
            ruleset = violation.get("ruleset", "")
            add("PMD", file_el.get("name", ""), violation.get("rule"), ruleset.lower() == "security",
                f"ruleset {ruleset}")
    status["PMD"] = "ok"
else:
    status["PMD"] = "missing output"

# Semgrep
path = os.path.join(RAW, "semgrep.json")
if os.path.exists(path):
    data = json.load(open(path))
    for result in data.get("results", []):
        meta = result.get("extra", {}).get("metadata", {})
        category = str(meta.get("category", "")).lower()
        add("Semgrep", result.get("path", ""), result.get("check_id", "").split(".")[-1],
            category == "security", f"category {category or 'n/a'}")
    status["Semgrep"] = "ok" if not data.get("errors") else f"ok ({len(data['errors'])} scan errors)"
else:
    status["Semgrep"] = "missing output"

# SonarQube: issues with a security impact or type VULNERABILITY, plus all security hotspots
issues_path, hotspots_path = os.path.join(RAW, "sonar_issues.json"), os.path.join(RAW, "sonar_hotspots.json")
if os.path.exists(issues_path) and os.path.exists(hotspots_path):
    for issue in json.load(open(issues_path)).get("issues", []):
        impacts = [i.get("softwareQuality") for i in issue.get("impacts", [])]
        relevant = issue.get("type") == "VULNERABILITY" or "SECURITY" in impacts
        add("SonarQube", issue.get("component", ""), issue.get("rule", ""), relevant,
            f"issue {issue.get('type')}")
    for hotspot in json.load(open(hotspots_path)).get("hotspots", []):
        add("SonarQube", hotspot.get("component", ""), hotspot.get("ruleKey", ""), True,
            f"hotspot {hotspot.get('vulnerabilityProbability', '')}")
    status["SonarQube"] = "ok"
else:
    status["SonarQube"] = "missing output"

# Ground truth
truth = {row["pair"]: row["verified"] == "True" for row in csv.DictReader(open(os.path.join(RES, "verification.csv")))}
verified = [p for p in PAIRS if truth.get(p[0])]
n = len(verified)

matrix, summary = [], []
hits = {tool: {} for tool in TOOLS}
for tool in TOOLS:
    sec = [f for f in findings if f["tool"] == tool and f["security"]]
    tp = fp = 0
    for pid, name, cwe, owasp in verified:
        v_rules = sorted({f["rule"] for f in sec if f["pair"] == pid and f["variant"] == "V"})
        s_rules = sorted({f["rule"] for f in sec if f["pair"] == pid and f["variant"] == "S"})
        hits[tool][pid] = (bool(v_rules), bool(s_rules), v_rules, s_rules)
        tp += bool(v_rules)
        fp += bool(s_rules)
    fn = n - tp
    recall = tp / n if n else 0.0
    precision = tp / (tp + fp) if (tp + fp) else None
    summary.append({"tool": tool, "run": status.get(tool), "verified_pairs": n, "TP": tp, "FN": fn, "FP": fp,
                    "recall": round(recall, 3), "precision": None if precision is None else round(precision, 3),
                    "security_findings": len(sec),
                    "all_findings": len([f for f in findings if f["tool"] == tool])})

any_tp = sum(any(hits[t][p[0]][0] for t in TOOLS if status.get(t) == "ok" or str(status.get(t, "")).startswith("ok")) for p in verified)
for pid, name, cwe, owasp in verified:
    row = {"pair": pid, "vulnerability": name, "cwe": cwe, "owasp": owasp}
    for tool in TOOLS:
        v, s, v_rules, s_rules = hits[tool][pid]
        row[tool] = ("found" if v else "missed") + (" + FP" if s else "")
        row[tool + " rules (V)"] = "; ".join(v_rules)
        row[tool + " rules (S)"] = "; ".join(s_rules)
    matrix.append(row)

with open(os.path.join(RES, "findings.csv"), "w", newline="") as h:
    w = csv.DictWriter(h, fieldnames=list(findings[0].keys()) if findings else ["tool"])
    w.writeheader()
    w.writerows(findings)
with open(os.path.join(RES, "matrix.csv"), "w", newline="") as h:
    w = csv.DictWriter(h, fieldnames=list(matrix[0].keys()) if matrix else ["pair"])
    w.writeheader()
    w.writerows(matrix)
with open(os.path.join(RES, "summary.csv"), "w", newline="") as h:
    w = csv.DictWriter(h, fieldnames=list(summary[0].keys()))
    w.writeheader()
    w.writerows(summary)

print()
print("=== DETECTION MATRIX (verified pairs; 'found' = vulnerable version flagged, '+ FP' = safe version flagged) ===")
print(f"{'Pair':<4} {'Vulnerability':<31}" + "".join(f"{t[:12]:<14}" for t in TOOLS))
for row in matrix:
    print(f"{row['pair']:<4} {row['vulnerability']:<31}" + "".join(f"{row[t]:<14}" for t in TOOLS))
print()
print("=== SUMMARY ===")
print(f"{'Tool':<22}{'Run':<14}{'TP':>4}{'FN':>4}{'FP':>4}{'Recall':>9}{'Precision':>11}")
for s in summary:
    prec = "n/a" if s["precision"] is None else f"{s['precision']:.0%}"
    print(f"{s['tool']:<22}{str(s['run'])[:13]:<14}{s['TP']:>4}{s['FN']:>4}{s['FP']:>4}{s['recall']:>9.0%}{prec:>11}")
print(f"All tools combined: {any_tp} of {n} verified vulnerabilities found by at least one tool")
