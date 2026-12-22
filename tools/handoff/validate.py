#!/usr/bin/env python3
"""
Parse the [HANDOFF_STATE] block at the end of an agent's output, check it
against protocol/handoff.schema.json's rules, and optionally against a test
case's expected.json.

  validate.py OUTPUT.md                     check the block, print it as JSON
  validate.py OUTPUT.md --expect expected.json
  validate.py OUTPUT.md --json              print only the parsed JSON

Exit code 0 = valid (and matches expectations), 1 = problems found.
Python 3.9+, standard library only (the schema rules are implemented here).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

AGENTS = ["Tier 1 SOC Analyst", "Tier 2 SOC Analyst", "Tier 3 SOC Analyst", "CTI Analyst",
          "Detection Engineer", "DFIR Analyst", "SOC Manager"]
LIST_FIELDS = ("Evidence_Refs", "Actionable_Summary")
ORDER = ["Incident_ID", "Current_Owner", "Parent_Agent", "Next_Agent", "Hop_Count", "Severity",
         "Confidence", "Requires_Human_Approval", "HITL_Status", "Approval_Reason",
         "Evidence_Refs", "Actionable_Summary"]
DISPOSITIONS = ["TRUE_POSITIVE", "BENIGN_TRUE_POSITIVE", "FALSE_POSITIVE",
                "FALSE_POSITIVE_RECURRING", "NEEDS_DATA"]


def _clean(v: str) -> str:
    v = v.strip().strip("`*").strip()
    if v.startswith("[") and v.endswith("]"):
        v = v[1:-1].strip()
    return v


def parse(text: str) -> Tuple[Dict[str, Any], List[str]]:
    errors: List[str] = []
    idx = text.rfind("[HANDOFF_STATE]")
    if idx < 0:
        return {}, ["no [HANDOFF_STATE] block found"]
    block = text[idx:].split("\n", 1)[1] if "\n" in text[idx:] else ""
    block = block.split("```")[0]  # stop at a closing code fence
    data: Dict[str, Any] = {}
    current_list = None
    for raw in block.splitlines():
        line = raw.rstrip()
        if not line.strip():
            continue
        m = re.match(r"^\s*[-*]\s*\**([A-Za-z_]+)\**\s*:\s*(.*)$", line)
        if m and m.group(1) in ORDER and not re.match(r"^\s{2,}[*-]", raw) :
            key, val = m.group(1), m.group(2).strip()
            if key in LIST_FIELDS:
                data[key] = [] if not val else [_clean(val)]
                current_list = key
            else:
                data[key] = _clean(val)
                current_list = None
            continue
        m = re.match(r"^\s+[*-]\s+(.*)$", raw)
        if m and current_list:
            data[current_list].append(_clean(m.group(1)))
            continue
        if line.startswith("#") or line.startswith("---"):
            break
    if "Hop_Count" in data:
        try:
            data["Hop_Count"] = int(str(data["Hop_Count"]))
        except ValueError:
            errors.append(f"Hop_Count is not an integer: {data['Hop_Count']!r}")
    return data, errors


def check(d: Dict[str, Any]) -> List[str]:
    e: List[str] = []
    for k in ORDER:
        if k not in d or d[k] in ("", []):
            e.append(f"missing field: {k}")
    if e:
        return e
    if not re.match(r"^(IRIS-\d+|IRIS-ALERT-\d+|TEST-[A-Za-z0-9-]+|PENDING)$", d["Incident_ID"]):
        e.append(f"Incident_ID format: {d['Incident_ID']!r}")
    if d["Current_Owner"] not in AGENTS:
        e.append(f"Current_Owner is not an agent title: {d['Current_Owner']!r}")
    if d["Parent_Agent"] not in AGENTS + ["HUMAN", "NONE"]:
        e.append(f"Parent_Agent invalid: {d['Parent_Agent']!r}")
    if d["Next_Agent"] not in AGENTS + ["HITL_GATE", "COMPLETE"]:
        e.append(f"Next_Agent invalid: {d['Next_Agent']!r}")
    if d["Next_Agent"] == d["Current_Owner"]:
        e.append("Next_Agent is the same as Current_Owner")
    if not isinstance(d["Hop_Count"], int) or not 1 <= d["Hop_Count"] <= 12:
        e.append("Hop_Count must be an integer from 1 to 12")
    for k, allowed in (("Severity", ["Low", "Medium", "High", "Critical"]),
                       ("Confidence", ["Low", "Medium", "High"]),
                       ("Requires_Human_Approval", ["YES", "NO"]),
                       ("HITL_Status", ["NOT_REQUIRED", "PENDING", "APPROVED", "DENIED"])):
        if d[k] not in allowed:
            e.append(f"{k} must be one of {allowed}, got {d[k]!r}")
    if not 2 <= len(d["Actionable_Summary"]) <= 5:
        e.append("Actionable_Summary needs 2 to 5 bullets")
    owner_is_manager = d["Current_Owner"] == "SOC Manager"
    if d["Requires_Human_Approval"] == "YES":
        if d["Approval_Reason"].lower() == "none":
            e.append("approval required but Approval_Reason is None")
        if d["HITL_Status"] == "NOT_REQUIRED":
            e.append("approval required but HITL_Status is NOT_REQUIRED")
        if not owner_is_manager and d["Next_Agent"] != "HITL_GATE":
            e.append("a specialist that needs approval must set Next_Agent: HITL_GATE")
        if not owner_is_manager and d["HITL_Status"] != "PENDING":
            e.append("only the SOC Manager records APPROVED/DENIED")
    else:
        if d["Next_Agent"] == "HITL_GATE":
            e.append("Next_Agent is HITL_GATE but Requires_Human_Approval is NO")
        if d["HITL_Status"] == "PENDING":
            e.append("HITL_Status PENDING but Requires_Human_Approval is NO")
        if d["Approval_Reason"].lower() != "none":
            e.append("Approval_Reason must be None when no approval is required")
    if d["Current_Owner"] == "Tier 1 SOC Analyst" and d["Severity"] == "Critical" \
            and d["Requires_Human_Approval"] != "YES":
        e.append("Tier 1 Critical needs the P1 HITL gate (Requires_Human_Approval: YES)")
    if d["Hop_Count"] == 1 and d["Parent_Agent"] not in ("NONE", "HUMAN"):
        e.append("Hop_Count 1 means a fresh alert: Parent_Agent should be NONE or HUMAN")
    return e


def report_fields(text: str) -> Dict[str, Any]:
    head = text[: text.rfind("[HANDOFF_STATE]")] if "[HANDOFF_STATE]" in text else text
    disp = None
    m = re.search(r"\|\s*\**Disposition\**\s*\|\s*`?\**([A-Z_]+)", head)
    if m:
        disp = m.group(1)
    # Techniques the agent explicitly rejects ("rule tag T1531 not used") don't count
    # The mapping is the report's "MITRE ATT&CK" table row; elsewhere a technique
    # may only be mentioned to rule it out
    row = re.search(r"^\|\s*\**MITRE[^|]*\|(.*)$", head, re.M)
    head = row.group(1) if row else head
    mapped = re.sub(r"(?i)rule tags? (?:T\d{4}(?:\.\d{3})?[^.;|]*?)not used[^|\n]*", "", head)
    mitre = sorted(set(re.findall(r"\bT\d{4}(?:\.\d{3})?\b", mapped)))
    return {"disposition": disp, "mitre": mitre}


def expect(d: Dict[str, Any], rep: Dict[str, Any], exp: Dict[str, Any]) -> List[str]:
    e: List[str] = []

    def one_of(name: str, actual: Any, allowed: Any) -> None:
        allowed = allowed if isinstance(allowed, list) else [allowed]
        if actual not in allowed:
            e.append(f"expected {name} in {allowed}, got {actual!r}")

    if "disposition" in exp:
        one_of("disposition", rep["disposition"], exp["disposition"])
    if "severity" in exp:
        one_of("Severity", d.get("Severity"), exp["severity"])
    if "next_agent" in exp:
        one_of("Next_Agent", d.get("Next_Agent"), exp["next_agent"])
    if "requires_human_approval" in exp:
        one_of("Requires_Human_Approval", d.get("Requires_Human_Approval"), exp["requires_human_approval"])
    for t in exp.get("mitre_includes", []):
        if not any(x == t or x.startswith(t + ".") for x in rep["mitre"]):
            e.append(f"expected MITRE technique {t} in the report")
    for t in exp.get("mitre_excludes", []):
        if t in rep["mitre"]:
            e.append(f"MITRE technique {t} should not be mapped (known mis-tag)")
    if "incident_id" in exp:
        one_of("Incident_ID", d.get("Incident_ID"), exp["incident_id"])
    return e


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("output", help="agent output (markdown)")
    ap.add_argument("--expect", help="test case expected.json")
    ap.add_argument("--json", action="store_true", help="print only the parsed block as JSON")
    a = ap.parse_args()
    text = Path(a.output).read_text(encoding="utf-8")
    data, errors = parse(text)
    if a.json:
        print(json.dumps(data, indent=2))
        return 0 if data else 1
    errors += check(data) if data else []
    rep = report_fields(text)
    if a.expect:
        errors += expect(data, rep, json.loads(Path(a.expect).read_text()))
    print(json.dumps({"handoff": data, "report": rep}, indent=2))
    if errors:
        print("\nFAIL", file=sys.stderr)
        for x in errors:
            print(f"  - {x}", file=sys.stderr)
        return 1
    print("\nPASS", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
