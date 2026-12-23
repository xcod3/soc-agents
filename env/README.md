# Environment

What the agents know about the lab. It's written in the **same vocabulary the
sanitizer produces**, so the documents and the alerts line up: an alert from
`DC01` with a source of `IP_TRUSTED_07` means the domain controller and an
unknown client on the Trusted VLAN.

The real values (subnets, IPs, hostnames, the AD domain) live only in
`~/.soc-agents/assets.json` on my Mac, with a copy in `/etc/soc-agents/` on the
SOC server. The source of truth for how the lab is
built is the home-soc-lab repo.

| File | What's in it |
| --- | --- |
| [network.md](network.md) | Zones, firewall policy, IDS/IPS, blind spots |
| [assets.md](assets.md) | Every known host by alias, its role, criticality and telemetry |
| [telemetry.md](telemetry.md) | Log sources, custom and built-in Wazuh rules, alert routing, known noise and mis-tags |

## Placeholder vocabulary

| Placeholder | Means |
| --- | --- |
| `DC01`, `WS01`, `SOC-SRV`, … | A known host (see assets.md) |
| `IP_DC01`, `IP_SOC-SRV`, `IP_GW` | That known host's IP |
| `IP_TRUSTED_nn` | A client on the Trusted VLAN that isn't in the assets list |
| `IP_LAB_nn` | A Lab VLAN address that isn't in the assets list (often a VM on DHCP) |
| `IP_IOT_nn` | A device on the IoT / guest VLAN |
| `IP_PRIV_nn` | A private address outside the three zones (Docker networks, VPN, other) |
| `IP_EXT_nn` | A public Internet address |
| `HOST_nn` | A hostname that isn't in the assets list |
| `USER_nn` | A user account (built-ins like SYSTEM, Administrator and root are kept) |
| `corp.example` / `CORP` | The Active Directory domain (DNS / NetBIOS) |
| `S-1-5-21-DOMSID_nn-<RID>` | A domain SID; the RID is real (500 = Administrator, 512 = Domain Admins) |
| `MAC_<OUI>_nn` | A MAC address; the OUI (vendor prefix) is real, for example `005056` is VMware |
| `HASH_SHA256_nn` | A file hash that was hidden |
| `EMAIL_nn`, `REDACTED_nn` | An e-mail address, or a value that must never be revealed |

The same real value always gets the same placeholder, across every alert.
Agents never try to guess the real value behind a placeholder.
