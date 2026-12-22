#!/usr/bin/env python3
"""
Routing policy: the deterministic part of a handoff, done by code.

The model decides the judgment calls (disposition, severity, confidence,
findings). This module derives what follows from them by rule, so a small
model can't get it inconsistent:

  Requires_Human_Approval, HITL_Status, Approval_Reason, Next_Agent

It rewrites the [HANDOFF_STATE] block and adds a "Policy corrections" note
listing every field it changed, so nothing is changed silently.

  policy.py OUTPUT.md            print the corrected report
  policy.py OUTPUT.md -i         correct the file in place

Rules: sops/hitl-gates.md and protocol/handoff-schema.md. Only Tier 1 has a
policy so far; other agents' blocks are returned unchanged.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from validate import ORDER, LIST_FIELDS, parse, report_fields  # noqa: E402

P1_REASON = "Declare a P1 incident and escalate to Tier 2"
FP_REASON = "Close as a permanent false positive and send a tuning request to the Detection Engineer"


def tier1_route(disposition: str, severity: str) -> Tuple[str, str, str, str]:
    """(Next_Agent, Requires_Human_Approval, HITL_Status, default Approval_Reason)."""
    if severity == "Critical":
        return "HITL_GATE", "YES", "PENDING", P1_REASON
    if disposition == "FALSE_POSITIVE_RECURRING":
        return "HITL_GATE", "YES", "PENDING", FP_REASON
    if disposition in ("BENIGN_TRUE_POSITIVE", "FALSE_POSITIVE"):
        return "COMPLETE", "NO", "NOT_REQUIRED", "None"
    if disposition == "TRUE_POSITIVE":
        return "Tier 2 SOC Analyst", "NO", "NOT_REQUIRED", "None"
    # NEEDS_DATA, or a disposition the model didn't state clearly
    return "SOC Manager", "NO", "NOT_REQUIRED", "None"


def unwrap(text: str) -> str:
    """Remove a code fence the model put around its whole answer."""
    m = re.match(r"^\s*(`{3,})[\w-]*\s*\n(.*)\n\s*\1\s*$", text, re.S)
    return m.group(2) + "\n" if m else text


def apply(text: str) -> Tuple[str, List[str]]:
    """Return the corrected report and the list of corrections."""
    text = unwrap(text)
    data, errors = parse(text)
    if not data or errors or data.get("Current_Owner") != "Tier 1 SOC Analyst":
        return text, []
    rep = report_fields(text)
    disp = rep.get("disposition") or ""
    nxt, appr, status, reason = tier1_route(disp, data.get("Severity", ""))
    want = {"Next_Agent": nxt, "Requires_Human_Approval": appr, "HITL_Status": status}
    if appr == "YES":
        # Keep the model's own wording of the action if it wrote one
        if str(data.get("Approval_Reason", "None")).strip().lower() in ("", "none"):
            want["Approval_Reason"] = reason
    else:
        want["Approval_Reason"] = "None"
    if not disp:
        want_note = "no disposition found in the report, so it goes to the SOC Manager"
    else:
        want_note = f"disposition {disp}, severity {data.get('Severity')}"

    changes = []
    for k, v in want.items():
        if data.get(k) != v:
            changes.append(f"{k}: {data.get(k)!s} → {v}")
            data[k] = v
    if not changes:
        return text, []
    return rebuild(text, data, changes, want_note), changes


def render_block(d: Dict[str, Any]) -> str:
    lines = ["### [HANDOFF_STATE]"]
    for k in ORDER:
        if k in LIST_FIELDS:
            lines.append(f"- {k}:")
            lines += [f"  * {x}" for x in d.get(k, [])]
        else:
            lines.append(f"- {k}: {d.get(k, '')}")
    return "\n".join(lines) + "\n"


def rebuild(text: str, d: Dict[str, Any], changes: List[str], why: str) -> str:
    head = text[: text.rfind("[HANDOFF_STATE]")]
    head = re.sub(r"[#\s]*$", "", head)                 # the "### " before [HANDOFF_STATE]
    head = re.sub(r"^\s*`{3,}\w*\s*\n", "", head)       # a code fence wrapping the whole answer
    note = ["### Policy corrections", "",
            f"The routing policy (tools/handoff/policy.py) set these from the {why}:", ""]
    note += [f"- {c}" for c in changes]
    return f"{head}\n\n" + "\n".join(note) + "\n\n" + render_block(d)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("output")
    ap.add_argument("-i", "--in-place", action="store_true")
    a = ap.parse_args()
    p = Path(a.output)
    new, changes = apply(p.read_text(encoding="utf-8"))
    for c in changes:
        print(f"policy: {c}", file=sys.stderr)
    if a.in_place:
        p.write_text(new, encoding="utf-8")
    else:
        sys.stdout.write(new)
    return 0


if __name__ == "__main__":
    sys.exit(main())
