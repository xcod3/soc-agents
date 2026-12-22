"""Run: python3 -m unittest discover -s tools/handoff/tests"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import policy  # noqa: E402
from validate import check, parse  # noqa: E402

REPORT = """## Triage: test

| Field | Value |
| --- | --- |
| Disposition | {disp} |
| Severity | {sev} |

### [HANDOFF_STATE]
- Incident_ID: TEST-X
- Current_Owner: Tier 1 SOC Analyst
- Parent_Agent: NONE
- Next_Agent: {nxt}
- Hop_Count: 1
- Severity: {sev}
- Confidence: High
- Requires_Human_Approval: {appr}
- HITL_Status: {status}
- Approval_Reason: {reason}
- Evidence_Refs:
  * wazuh:rule=1 alert=1
- Actionable_Summary:
  * finding
  * task
"""


def report(disp, sev, nxt="Tier 2 SOC Analyst", appr="NO", status="NOT_REQUIRED", reason="None"):
    return REPORT.format(disp=disp, sev=sev, nxt=nxt, appr=appr, status=status, reason=reason)


class PolicyTest(unittest.TestCase):
    def routed(self, text):
        out, changes = policy.apply(text)
        d, errors = parse(out)
        self.assertEqual(errors, [])
        self.assertEqual(check(d), [], out)
        return d, changes, out

    def test_critical_gets_the_p1_gate(self):
        d, changes, out = self.routed(report("TRUE_POSITIVE", "Critical"))
        self.assertEqual((d["Next_Agent"], d["Requires_Human_Approval"], d["HITL_Status"]),
                         ("HITL_GATE", "YES", "PENDING"))
        self.assertEqual(d["Approval_Reason"], policy.P1_REASON)
        self.assertIn("### Policy corrections", out)
        self.assertTrue(out.rstrip().endswith("* task"))

    def test_recurring_fp_gets_the_fp_gate_and_keeps_the_models_reason(self):
        d, _, _ = self.routed(report("FALSE_POSITIVE_RECURRING", "Low", "HITL_GATE", "YES", "PENDING",
                                     "Tune rule 92058 for sdbinst -m -bg"))
        self.assertEqual(d["Approval_Reason"], "Tune rule 92058 for sdbinst -m -bg")

    def test_benign_completes(self):
        d, changes, _ = self.routed(report("BENIGN_TRUE_POSITIVE", "Low"))
        self.assertEqual(d["Next_Agent"], "COMPLETE")
        self.assertEqual(len(changes), 1)

    def test_true_positive_goes_to_tier2_without_a_gate(self):
        d, _, _ = self.routed(report("TRUE_POSITIVE", "High", "HITL_GATE", "YES", "PENDING", "Isolate WS02"))
        self.assertEqual((d["Next_Agent"], d["Requires_Human_Approval"], d["Approval_Reason"]),
                         ("Tier 2 SOC Analyst", "NO", "None"))

    def test_needs_data_and_unknown_go_to_the_manager(self):
        for disp in ("NEEDS_DATA", "SOMETHING_ELSE"):
            d, _, _ = self.routed(report(disp, "Medium"))
            self.assertEqual(d["Next_Agent"], "SOC Manager")

    def test_correct_block_is_untouched(self):
        text = report("TRUE_POSITIVE", "High")
        self.assertEqual(policy.apply(text), (text, []))

    def test_other_agents_are_untouched(self):
        text = report("TRUE_POSITIVE", "Critical").replace("Current_Owner: Tier 1 SOC Analyst",
                                                           "Current_Owner: Tier 2 SOC Analyst")
        self.assertEqual(policy.apply(text), (text, []))


if __name__ == "__main__":
    unittest.main()
