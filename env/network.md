# Network

All traffic goes through **GW**, a UniFi Cloud Gateway Fiber. The ISP gateway is
in IP passthrough, so GW holds the public IP and its IDS/IPS sees all traffic
to and from the Internet.

## Zones

| Zone | Placeholder | Members | Can reach |
| --- | --- | --- | --- |
| Trusted VLAN | `IP_TRUSTED_nn` | MACMINI, MBA, KALI (VM on the Mac mini) | Everything (admin) |
| IoT / guest VLAN | `IP_IOT_nn` | Smart devices, guest Wi-Fi; later a honeypot Pi | Internet only |
| Lab VLAN | `IP_LAB_nn` | SOC-SRV and every KVM VM (DC01, WS01, WS02, MS3-UB, MS3-WIN) | Internet; **not** Trusted |
| Isolated libvirt network | n/a | Nothing yet (saved for malware work) | Nothing outside the server |

## Firewall policy (zone-based, in order)

1. **Trusted → Lab:** allowed (SSH, web UIs, and attack traffic from KALI).
2. **Lab → Trusted:** new connections blocked. **A Lab host opening a connection to a Trusted host is abnormal.**
3. **IoT / guest → Trusted and Lab:** blocked. **Any IoT host reaching Lab or Trusted is abnormal.**
4. **WAN → anything:** blocked. There is no port forwarding. Remote access will be WireGuard on GW (not built yet).

## IDS/IPS

- UniFi IDS/IPS with Emerging Threats signatures, sending CEF syslog to Wazuh.
- UniFi event **200** = detected only, **201** = blocked.
- The IPS mode is switched to detect-only during attack exercises, so an exercise alert can be 200 where a normal day would be 201.

## Blind spots (say so when they matter)

- **Traffic between VMs on the server's bridge never passes GW**, so the IDS doesn't see KVM-to-KVM traffic (for example WS01 → DC01, or MS3 → DC01). Only the Wazuh agents on the Windows hosts see part of it. Suricata on the bridge is planned, not built.
- **MS3-UB and MS3-WIN have no Wazuh agent.** Activity on them is visible only from the network side and only when it crosses GW.
- **The Macs and KALI have no Wazuh agent.** Their activity shows up only as network events (IDS, firewall, Wi-Fi) or as logons on the hosts they reach.
- **Wi-Fi monitoring** (Kismet) is planned, not built.

## Name resolution

- DC01 is DNS for the AD domain `corp.example`.
- GW serves the `.lab` names (`wazuh.lab`, `iris.lab`, `shuffle.lab`, `vm.lab`), all pointing to SOC-SRV, where Caddy reverse-proxies them on 443. These names are kept as they are in alerts.
- Domain-joined machines can't resolve `.lab` names yet (no conditional forwarder on DC01).
