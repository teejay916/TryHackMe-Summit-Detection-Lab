# TryHackMe: Summit — Purple-Team & Detection Engineering Write-Up

## Overview
This write-up documents a purple-team detection exercise modeled after **David J. Bianco's Pyramid of Pain** against an adversary persona ("Sphinx") operating in a Windows/SIEM environment[cite: 10]. Starting from static indicators and escalating to behavioral and TTP-based detections, each stage forced the adversary to adapt, retool, and incur higher operational cost.

> **Note:** Lab flag strings are omitted or redacted for clean portfolio presentation.

---

## Pyramid of Pain Progression

| Tier | Artifact / Telemetry | Defensive Action / Detection Logic | Adversary Impact |
| :--- | :--- | :--- | :--- |
| **1. Hash Values** | `sample1.exe` | Blocked file hash | Rebuilt binary; escalated to network IOCs |
| **2. IP Addresses** | `sample2.exe` | Denied outbound traffic to `154.35.10.113`[cite: 1] | Rotated infrastructure; shifted to domains |
| **3. Domain Names** | `sample3.exe` | Blocked domain `emudyn.bresonicz.info`[cite: 4] | Shifted away from domain reliance to host actions |
| **4. Host Artifacts** | `sample4.exe` | Sysmon rule detecting `DisableRealtimeMonitoring = 1` under Windows Defender Real-Time Protection (`TA0005` — Defense Evasion) | Abandoned registry tampering; moved to server-side / behavioral tradecraft |
| **5. Tools** | `sample5.exe` (`outgoing_connections.log`) | Sysmon network rule (`EventID 3`) targeting periodic beaconing (`Size: 97` bytes, `Frequency: 1800` seconds / 30 min, wildcard IP/port) mapped to `TA0011` (Command and Control) | Forced to retool and abandon current implant |
| **6. TTPs** | `sample6.exe` (`commands.log`) | Sysmon process rule (`cmd.exe` command-line matching reconnaissance/staging such as `%temp%\exfiltr8.log`, `systeminfo`, `ipconfig`, `netstat`, `net`) mapped to `TA0007` (Discovery) | High cost to change ingrained tradecraft; engagement concluded |
---

## Stage-by-Stage Analysis

### Stage 1: Hash Values (`sample1.exe`)
I analyzed `sample1.exe` (202.50 KB PE32+ executable on Windows 10 x64 v1803, PID 2492) in the Malware Sandbox. The report flagged it with `Trojan.Metasploit.A`, noted a `METASPLOIT was detected` alert, and identified suspicious activity where the process connects to an unusual port, alongside baseline host reconnaissance checks (machine GUID, LSA protection, computer name, and supported languages). Blocking the file's hash stopped this exact binary quickly, though recompiling or altering the file changes the hash.

![Sample 1 Sandbox Analysis](<Screenshot 2026-12-07 220550.png>)

After pulling the file hashes from the Malware Sandbox report, I went to **IOC Management → Manage Hashes** in PicoSecure, selected **MD5**, and submitted `cbda8ae000aa9cbe7c8b982bae006c2a` to the Hash Blocklist. Adding the hash updated the EDR signatures to block `sample1.exe` from executing and triggered the next message from Sphinx.

![Blocking sample1.exe MD5 hash in Manage Hashes](<Screenshot 2026-12-07 220928.png>)

---
### Stage 2: IP Addresses (`sample2.exe`)
Reviewing the Network Activity for `sample2.exe` (PID 1927), I saw 1 HTTP request and 3 TCP/UDP connections. Two of those connections went to `40.97.128.3:443` and `40.97.128.4:443` under Microsoft Corporation on standard HTTPS port 443, which looked like normal background noise. The standout connection was a `GET` request to `hxxp[:]//154.35.10.113:4444/uvLk8Yl32` on non-standard port `4444`, tied to **Intrabuzz Hosting Limited** rather than a known expected service—making `154.35.10.113` the clear malicious IP indicator to block.

![Sample 2 Network Activity](<sample2-network-activity.png (2).png>)

To block `sample2.exe` from reaching its command-and-control server, I opened **IOC Management → Firewall Rule Manager** and created an **Egress** rule with **Source IP** set to `any` (wildcard), **Destination IP** set to `154.35.10.113`, and **Action** set to **Deny**. Saving the rule stopped outbound connections to that IP address and prompted the next message from Sphinx.

![Blocking sample2.exe C2 IP in Firewall Rule Manager](<sample2-firewall-deny-rule.png.png>)

### Stage 3: Domain Names (`sample3.exe`)
Reviewing the Network Activity for `sample3.exe` (PID 1021), I observed 2 HTTP requests, 4 TCP/UDP connections, and 2 DNS requests. As before, the outbound HTTPS connection to `services.microsoft.com` (`40.97.128.4:443`) under Microsoft Corporation was normal baseline traffic. However, `sample3.exe` also queried the domain `emudyn.bresonicz.info`, which resolved to `62.123.140.9` (hosted on **Xplorita Cloud Services**) and made `GET` requests to `hxxp[:]//emudyn.bresonicz.info:1337/kzn293la` and `hxxp[:]//emudyn.bresonicz.info/backdoor.exe`—which then spawned `backdoor.exe` (PID 2712) connecting back to `62.123.140.9:80`. Because the adversary switched to a domain to dynamically point to new IP addresses, blocking the domain `emudyn.bresonicz.info` itself was the right next step on the Pyramid of Pain.

![Sample 3 Network Activity](<sample3-network-activity.png.png>)

To stop `sample3.exe` from resolving its C2 infrastructure, I went to **IOC Management → DNS Rule Manager** and created a rule named **Block Sphinx C2 Domain** under the **Malware** category, setting **Domain Name** to `emudyn.bresonicz.info` and **Action** to **Deny**. Blocking the domain at the DNS level—including all of its subdomains—prevents the attacker from simply updating DNS records to rotate behind new IP addresses whenever an IP is blocked, cutting off `sample3.exe` from reaching its command-and-control server.

![Blocking sample3.exe C2 domain in DNS Rule Manager](<sample3-dns-deny-rule.png.png>)

### Stage 4: Host Artifacts (`sample4.exe`)
Looking at `sample4.exe` (PID 3806), I first noticed the attacker rotated their network infrastructure to a new domain (`cranes0ft.iniware.xyz`) and IP (`102.23.20.118`), proving why blocking single domains or IPs wasn't enough. Moving down to **Registry Activity** (3 total events: 1 read, 2 write), I found the key host artifact under **Modification events**: `sample4.exe` performed a `write` operation to `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection`, setting `DisableRealtimeMonitoring` to `1` to turn off Windows Defender's real-time protection (while the `explorer.exe` and `notepad.exe` entries were benign user UI events). Because tampering with this registry value is a clear defense-evasion artifact (`TA0005` / `T1562.001`), building a Sigma rule to detect it was the next move.

![Sample 4 Registry Activity](<sample4-registry-activity.png>)

To catch this defense-evasion behavior regardless of what filename, hash, IP, or domain the attacker uses next, I navigated to **IOC Management → Sigma Rule Builder** and created a custom behavioral detection rule:

* **Log Source (Step 1):** Selected **Sysmon Event Logs** to monitor Windows system-level telemetry.
* **Event Type (Step 2):** Targeted **Registry Modifications** to alert whenever system settings or security policies are altered.
* **Rule Conditions (Step 3):**
  * **Registry Key:** `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection`
  * **Registry Name:** `DisableRealtimeMonitoring`
  * **Value:** `1`
  * **MITRE ATT&CK ID:** `Defense Evasion (TA0005)`

Validating and saving this rule generated a `high`-severity Sigma rule (`Modification of Windows Defender Real-Time Protection`), which immediately detected the registry tampering and forced Sphinx to abandon host-level Defender disabling and escalate to the next tier.

![Creating Sigma rule for Windows Defender tampering](<sample4-sigma-registry-rule.png>)

### Stage 5: Tools (`sample5.exe`)
Reviewing `outgoing_connections.log` for the compromised host (`10.10.15.12`), I separated normal irregular traffic (varying timestamps and payload sizes ranging from `805` to `95021` bytes) from a clear automated pattern: starting at `09:00:00` and repeating exactly every 30 minutes (`1800` seconds) through `21:00:00`, the host sent outbound traffic to `51.102.10.19` on port `443` with a fixed size of `97 bytes`. Rather than bulk data exfiltration, a small, uniform payload firing on a strict timer is classic command-and-control (C2) **beaconing**—an implant checking in with its server for tasks over encrypted HTTPS. Because blocking a single IP or port won't stop the tool if the attacker changes infrastructure, building a behavioral network rule targeting the `97`-byte size and `1800`-second interval was the right detection move.

![Sample 5 Outgoing Connections Log](<sample5-outgoing-connections-log.png>)

To detect this C2 beaconing pattern regardless of whether the attacker changes IP addresses or ports, I returned to **IOC Management → Sigma Rule Builder** and created a behavioral network rule:

* **Log Source (Step 1):** Selected **Sysmon Event Logs** (`EventID: 3` — Network Connection).
* **Event Type (Step 2):** Targeted **Network Connections** to inspect outbound traffic patterns.
* **Rule Conditions (Step 3):**
  * **Remote IP:** `any` (`'*'`)
  * **Remote Port:** `any` (`'*'`)
  * **Size (bytes):** `97`
  * **Frequency (seconds):** `1800`
  * **MITRE ATT&CK ID:** `Command and Control (TA0011)`

Validating the rule deployed a `high`-severity Sigma alert (`Alert on Suspicious Beacon Network Connections`) to PicoSecure's SIEM, immediately flagging the periodic check-in and forcing Sphinx to abandon their implant and move to the final stage.

![Creating Sigma rule for C2 beaconing traffic](<sample5-sigma-beacon-rule.png>)

### Stage 6: TTPs (`sample6.exe`)
Examining the `commands.log` attachment for `sample6.exe`, I found a sequence of built-in Windows discovery commands whose outputs are all appended (`>>`) to `%temp%\exfiltr8.log` for staging:

* **Directory & File Discovery:** `dir c:\`, `dir "c:\Documents and Settings"`, `dir "c:\Program Files\"`, and `dir d:\` to map drives, user directories, and installed software.
* **Privilege & User Discovery:** `net localgroup administrator` to check local administrative accounts.
* **System Information Discovery:** `ver` and `systeminfo` to gather OS version, build, and host configuration details.
* **Network & Service Discovery:** `ipconfig /all`, `netstat -ano`, and `net start` to enumerate network interfaces/DNS/IPs, active connections and owning PIDs, and running services.

Because attackers rely on these same living-off-the-land reconnaissance behaviors and staging paths (`%temp%\exfiltr8.log`) even when they change scripts or tooling, writing a behavioral Sigma rule targeting these command-line patterns (`Discovery` — `TA0007`) is the highest-value detection at the top of the Pyramid of Pain.

![Sample 6 Commands Log](<sample6-commands-log.png>)

To catch this reconnaissance and staging behavior regardless of which specific discovery commands the attacker swaps in, I returned to **IOC Management → Sigma Rule Builder** and created a process-creation rule:

* **Log Source (Step 1):** Selected **Sysmon Event Logs** (`EventID: 1` — Process Creation).
* **Event Type (Step 2):** Targeted **Process Creation** to inspect spawned command interpreters and their arguments.
* **Rule Conditions (Step 3):**
  * **Target Processes (`Image`):** `*\cmd.exe` and `*\powershell.exe`
  * **Command Line (`CommandLine`):** `*>> %temp%\exfiltr8.log*`
  * **MITRE ATT&CK Tactics:** `Discovery (TA0007)`, `Collection (TA0009)`, and `Exfiltration (TA0010)`

Deploying this rule (`Alert on Potential Exfiltration through Process Creation`) caught `sample6.exe` staging its reconnaissance output into `%temp%\exfiltr8.log`, neutralizing Sphinx's final TTPs and completing the Pyramid of Pain challenge.

![Creating Sigma rule for reconnaissance command-line staging](<sample6-sigma-process-rule.png>)

---

## Key Detection Engineering Takeaways

1. **Static IOCs are cheap to rotate:** Blocking hashes, single IPs, or single domains stops a specific indicator quickly, but attackers can swap infrastructure or recompile payloads with low friction[cite: 1, 4].
2. **Behavioral rules resist infrastructure changes:** In `outgoing_connections.log`, matching on consistent payload size (`97` bytes) and regular interval (`1800` seconds) rather than a single IP or port caught the beaconing pattern even when IPs and protocols shifted.
3. **TTP detections target tradecraft:** In `commands.log`, enumerating system info, network state, drives, and local groups while staging output to `%temp%\exfiltr8.log` reflects repeatable attacker habits (`TA0007` — Discovery) that are far harder to change than a filename or hash.
4. **MITRE ATT&CK mapping adds SOC context:** Tagging rules with tactics such as `TA0005` (Defense Evasion), `TA0011` (Command and Control), and `TA0007` (Discovery) clarifies *what* behavior occurred and speeds up triage and hunting[cite: 11].
