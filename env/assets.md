# Assets

Known hosts, by the alias the sanitizer gives them. A host that isn't in this
list shows up as `HOST_nn`, and an address as `IP_<ZONE>_nn`. **An unknown host
is a finding in itself**: say so in the report.

## Criticality tiers

- **Tier 0:** if it's compromised, everything is. Raise severity one step.
- **Tier 1:** normal workstations and admin machines.
- **Tier 2:** intentionally vulnerable or attacker machines. Expected to be noisy.

## Hosts

| Alias | Zone | Role | OS | Tier | Telemetry in Wazuh |
| --- | --- | --- | --- | --- | --- |
| GW | All (gateway) | UniFi Cloud Gateway Fiber: router, zone firewall, IDS/IPS, DNS for `.lab`, Wi-Fi controller | UniFi OS | 0 | CEF syslog: IDS/IPS, firewall, Wi-Fi client events |
| SOC-SRV | Lab | Ubuntu Server 24.04. Hypervisor (KVM/libvirt, Cockpit), Wazuh manager + indexer + dashboard (native), DFIR-IRIS and Shuffle (Docker), Caddy. Runs the local LLM (Ollama, RTX 3070 8GB) and the Tier 1 triage service. | Ubuntu 24.04 | 0 | Wazuh agent 000 (the manager itself): syslog, auth, sudo |
| DC01 | Lab | Domain controller and DNS for `corp.example` | Windows Server 2025 (evaluation) | 0 | Wazuh agent; Security log, Sysmon, PowerShell |
| WS01 | Lab | Domain-joined workstation | Windows 11 Enterprise | 1 | Wazuh agent; Security log, Sysmon, PowerShell |
| WS02 | Lab | Domain-joined workstation | Windows 11 Enterprise | 1 | Wazuh agent; Security log, Sysmon, PowerShell |
| MS3-UB | Lab | Metasploitable3, intentionally vulnerable | Ubuntu 14.04 | 2 | None (network only) |
| MS3-WIN | Lab | Metasploitable3, intentionally vulnerable | Windows Server 2008 R2 | 2 | None (network only) |
| KALI | Trusted | Attacker VM (VMware on the Mac mini). Authorized **only** inside a declared exercise window | Kali Linux | 2 | None (network only) |
| MACMINI | Trusted | Xc0d3's desk workstation; hosts KALI | macOS | 1 | None |
| MBA | Trusted | Xc0d3's laptop | macOS | 1 | None |

## Accounts

- Domain accounts appear as `USER_nn`. Built-in names (Administrator, krbtgt, SYSTEM, Guest) are kept.
- RID 500 is the built-in Administrator; RID 512 is Domain Admins. Anything touching those is privileged.
- Standard test users exist in the domain for attack scenarios (one was compromised in a password-spray exercise, INV-002).

## Known quirks

- DC01 still has its **default Windows hostname**; the sanitizer maps it to `DC01`. A rename is on the roadmap.
- DC01 is a Windows Server **evaluation**: expiry warnings and licensing events are expected.
- KALI's MAC has the VMware OUI (`005056`). The KVM VMs use the QEMU/KVM OUI (`525400`). So a `MAC_005056_nn` on the Trusted VLAN is almost certainly KALI or another VMware VM on a Mac, and a `MAC_525400_nn` is a VM on SOC-SRV.
