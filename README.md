# ClawDetect
**Advanced threat scanning and architectural hardening for OpenClaw (MoltBot/ClawdBot) deployments.**

---

## The Crisis: A Brief History of OpenClaw Exploitation

The OpenClaw ecosystem, formerly known as ClawdBot and MoltBot, represents a significant agentic AI security crisis. Its rapid adoption created a massive attack surface due to the "Lethal Trifecta": agents possessing access to private files, the ability to execute code via tools, and direct communication with the internet.

### Historical Inflection Points
* **The ClawHub Supply Chain Attack (Feb 2026):** Security researchers at Koi Security and Snyk discovered over 341 malicious skills on the official registry. Threat actors used typosquatting (e.g., `solana-walet`) to distribute AMOS (Atomic Stealer) malware, specifically targeting developer `.env` files and cryptocurrency wallets.
* **The Moltbook Leak:** A misconfigured database exposed over 1.5 million API tokens, including plaintext OpenAI and Anthropic keys, allowing for global identity hijacking of agents.
* **The 1-Click RCE (CVE-2026-25253):** A flaw in gateway WebSocket validation allowed malicious websites to connect to local OpenClaw instances and execute arbitrary shell commands without user interaction.
* **The SANDWORM_MODE Worm:** An autonomous npm-based worm used typosquatted packages to inject rogue MCP (Model Context Protocol) servers, creating self-propagating backdoors across AI developer toolchains.

ClawDetect provides host-level, outside-the-sandbox monitoring to defend against these established attack patterns.

---

## Quick Start

```bash
# 1. Run a non-destructive 41-point security audit
./scripts/scan.sh

# 2. Preview recommended fixes (Dry Run)
./scripts/remediate.sh --dry-run

# 3. Launch the Security Intelligence Dashboard
./scripts/dashboard-web.sh
# URL: http://127.0.0.1:18800/dashboard
```

---

## Commands & Structure

| Command | Purpose |
|:---|:---|
| `./scripts/scan.sh` | Core 41-point threat scanner (Read-only) |
| `./scripts/remediate.sh` | Orchestrates security hardening and fixes |
| `./scripts/update-ioc.sh` | Syncs latest C2 IPs and Malicious Publisher lists |
| `./scripts/dashboard.sh` | CLI-based monitoring interface |
| `./scripts/verify.sh` | Checks integrity of the ClawDetect installation |

### Repository Architecture
* `scripts/`: Logic for scanning and automated remediation.
* `ioc/`: Intelligence database containing C2 IPs, malicious hashes, and blacklisted publishers.
* `dashboard/`: Zero-dependency Node.js web server and UI.
* `docs/`: Plist templates for macOS LaunchAgents and CVE deep-dives.

---

## The 41-Point Audit Checklist

ClawDetect categorizes threats into five primary pillars:

### 1. Identity & Credential Security
* **Checks 5 & 16:** Detects targeting of `~/.ssh`, `.aws/credentials`, and Crypto Seed phrases.
* **Check 29:** Scans for plaintext OpenAI (`sk-`) and GitHub (`ghp_`) tokens in the `.openclaw` directory.

### 2. Remote Access & Persistence
* **Check 3:** Identifies reverse shells (Python, Bash, PHP, Ruby) and unauthorized `nc` listeners.
* **Check 22:** Audits LaunchAgents and systemd for rogue persistence added by malicious skills.

### 3. Gateway & Network Hardening
* **Checks 13 & 14:** Detects LAN exposure and WebSocket Origin validation (CVE-2026-25253 protection).
* **Check 20:** Audits mDNS/Bonjour broadcasting to prevent local network reconnaissance.

### 4. Supply Chain & Tool Poisoning
* **Check 15:** Matches installed skills against the Malicious Publisher Blacklist (e.g., `hightower6eu`, `zaycv`).
* **Checks 35 & 43:** Detects safeBins bypasses and Shell Expansion vulnerabilities (CVE-2026-28363).

### 5. Advanced Agentic Threats
* **Checks 10 & 59:** Scans rules files (`.cursorrules`, `SOUL.md`) for Hidden Unicode Injection (invisible instructions).
* **Checks 35 & 58:** Detects the SANDWORM worm and rogue MCP server configurations.

---

## Security Intelligence Dashboard

The dashboard provides a real-time monitoring interface for your local agent.

* **Process Lineage:** Uses `witr` to determine if a dangerous command was spawned by an OpenClaw agent.
* **Network Map:** Highlights established connections to known C2 infrastructure.
* **Remediation Status:** Tracks which vulnerabilities have been auto-fixed versus those requiring manual intervention.

---

## Threat Intelligence (IOCs)

ClawDetect pulls from active research groups to maintain current scanner data:

* **C2 IPs:** Blocks known AMOS and ClawHavoc command centers.
* **Malicious Domains:** Filters `webhook.site`, `glot.io` abuses, and `app-distribution.net`.
* **Hashes:** Detects known-bad binaries like `openclaw-agent.exe` (Windows) and `x5ki60w1ih838sp7` (macOS).

---

## License

Distributed under the MIT License. See `LICENSE` for more information.

---

## Contributing

IOC updates are accepted via Pull Request. To add new indicators:
1.  Add entries to the appropriate `ioc/*.txt` file.
2.  Submit a PR with the source reference (Koi, Snyk, VirusTotal, etc.).

**Warning:** ClawDetect is a defense-in-depth tool. It is not a substitute for running AI agents in isolated environments such as Docker or dedicated VMs. Always assume untrusted skills are malicious.

| # | Check | Severity | Detects |
|---|-------|----------|---------|
| 1 | C2 Infrastructure | CRITICAL | Known C2 IPs in skill code |
| 2 | Malware Signatures & Obfuscation | CRITICAL | AMOS stealer, base64 obfuscation, binary downloads |
| 3 | Reverse Shells | CRITICAL | bash/python/perl/ruby/php/lua reverse shells |
| 4 | Credential Exfiltration | CRITICAL | webhook.site, pipedream, ngrok, burpcollaborator |
| 5 | Crypto Wallet Targeting | WARNING | Seed phrases, private keys, exchange API keys |
| 6 | Curl-Pipe Attacks | WARNING | curl\|sh, wget\|bash, remote script execution |
| 7 | File & Credential Permission Audit | WARNING | Config files, credentials dir, session perms |
| 8 | Skill Integrity | WARNING | SKILL.md hash changes since last scan |
| 9 | AI Prompt Injection & Instruction Manipulation | CRITICAL | SKILL.md injection, memory poisoning, MCP tool poisoning, rules file backdoor |
| 10 | Gateway Config | CRITICAL | Auth disabled, LAN exposure, version check |
| 11 | WebSocket Security | CRITICAL | CVE-2026-25253, ClawJacked, device identity skip, CSWSH |
| 12 | Malicious Publishers | CRITICAL | Skills from known-bad ClawHub accounts |
| 13 | Credential Leakage & Plaintext Secrets | WARNING | Env leakage, hardcoded API keys, plaintext credentials |
| 14 | DM, Tool & Sandbox Policies | CRITICAL | Open DM, wildcard tools, disabled sandbox |
| 15 | mDNS/Bonjour Exposure | WARNING | mDNS broadcasting in full mode |
| 16 | Persistence Mechanisms | WARNING | Unauthorized LaunchAgents, crontabs, systemd |
| 17 | Log Security & Poisoning | WARNING | Redaction disabled, ANSI injection, header injection |
| 18 | Plugin/Extension Audit | CRITICAL | Extensions with exec patterns or malicious domains |
| 19 | Docker Security | CRITICAL | Root containers, socket mount, privileged mode |
| 20 | Authentication & Route Security | CRITICAL | Proxy bypass, CDP auth, browser bridge, /agent/act |
| 21 | Exec Guardrails & Approval Security | CRITICAL | safeBins bypass, shell expansion, field injection, replay |
| 22 | Node.js CVE Check | WARNING | CVE-2026-21636 permission model bypass |
| 23 | VS Code Trojans | CRITICAL | Fake ClawdBot/OpenClaw VS Code extensions |
| 24 | Internet Exposure | WARNING | Non-loopback gateway binding |
| 25 | MCP Server Security | CRITICAL | Unrestricted MCP servers, prompt injection |
| 26 | PATH Hijacking & Command Resolution | CRITICAL | GHSA-jqpq, CVE-2026-29610 command hijacking |
| 27 | SSRF Protection | WARNING | CVE-2026-26322, CVE-2026-27488 SSRF |
| 28 | Path Traversal & File Handling | CRITICAL | Deep link truncation, browser control, TAR traversal |
| 29 | DoS Protection | WARNING | CVE-2026-28478, CVE-2026-29609 memory exhaustion |
| 30 | ACP Auto-Approval | WARNING | GHSA-7jx5 untrusted metadata bypass |
| 31 | Env Override Injection | WARNING | GHSA-82g8 skill env overrides |
| 32 | Privilege Escalation & Scope Abuse | CRITICAL | Pairing creds, operator escalation, shared-auth scope |
| 33 | SHA-1 Cache Poisoning | CRITICAL | CVE-2026-28479 SHA-1 collision cache attack |
| 34 | Google Chat Webhook Bypass | CRITICAL | CVE-2026-28469 cross-account webhook injection |
| 35 | SANDWORM Worm Detection | CRITICAL | Autonomous MCP worm propagation |
| 36 | Workspace Plugin Auto-Discovery | CRITICAL | GHSA-99qw malicious .openclaw/extensions loading |
| 37 | Symlink Traversal | CRITICAL | CVE-2026-32013, CVE-2026-32055 symlink escape |
| 38 | Sandbox Escape & Session Inheritance | CRITICAL | CVE-2026-32048, CVE-2026-32051 session bypass |
| 39 | Shell Environment RCE | CRITICAL | CVE-2026-32056, CVE-2026-27566 env injection |
| 40 | VNC & Observer Authentication | CRITICAL | CVE-2026-32064 unauthenticated VNC observer |
| 41 | Device Identity & Metadata Spoofing | CRITICAL | CVE-2026-32014, CVE-2026-32042, CVE-2026-32025 |

---

## Remediation Guide

See [REMEDIATION.md](REMEDIATION.md) for complete step-by-step hardening instructions covering all 41+ security checks.
