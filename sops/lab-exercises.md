# Lab exercises (declared attack windows)

I attack my own lab from KALI and from my Macs. Agents must not guess that an
alert is "probably Xc0d3 testing": an unknown attacker would look the same. An
alert counts as an exercise **only** when it matches a declared window.

## Declaring an exercise

Give the agent an `EXERCISE` block with the alert, or keep the current one in
`test-cases/exercises.md`:

```text
EXERCISE
- Name: Scenario 003, Kerberoasting
- Window (UTC): 2026-12-13 02:00 to 2026-12-13 04:00
- Source: KALI (IP_KALI)
- Targets: DC01, any domain account
- Techniques: T1558.003
```

## How agents use it

- **Exact match** (source, target, technique and time all inside the window): disposition `BENIGN_TRUE_POSITIVE`, lower severity one step, and still list what the detection caught. Exercise alerts are how detections get proven, so say whether the detection worked.
- **Partial match** (for example, the right source but a technique that wasn't declared, or a target outside the list): treat as a real incident. Say what didn't match.
- **No window declared**: treat as real, even when the source is KALI.

The related attack-scenario write-up in home-soc-lab is read **after** a case is
closed, never during triage, so the investigation stays honest.
