# CASE FILE: JADEPUFFER — Agentic AI Ransomware Targeting Database Infrastructure

**Classification:** Threat Research / Malware & Adversary Behavior Analysis
**Analyst:** Gopi
**Primary Source:** Sysdig Threat Research Team — *JADEPUFFER: Agentic Ransomware for Automated Database Extortion*
**Status:** Case Closed — Analysis Complete

---

## 1. Executive Summary

JADEPUFFER is a documented ransomware operation notable less for its individual techniques — which are largely established TTPs — and more for *how* those techniques were chained and executed. According to Sysdig's research, the operation was driven by an AI agent that performed reconnaissance, credential harvesting, lateral movement, and database destruction with minimal human steering, including the ability to detect failed actions and autonomously revise its approach mid-operation.

The intrusion began with exploitation of an internet-facing Langflow server and ultimately pivoted into a production environment running MySQL and Alibaba Nacos, where the agent encrypted configuration data, destroyed source tables, and left a ransom note embedded directly in the database rather than as a filesystem artifact.

For SOC and DFIR teams, this case is a useful model for a broader shift: detection strategies built around known malware signatures are less effective against an adversary that can write, test, and repair its own commands in near real time.

---

## 2. Attack Chain

### Stage 1 — Initial Access
- **Vector:** Internet-facing Langflow server
- **Vulnerability:** CVE-2025-3248 — authentication flaw enabling arbitrary Python execution
- **Delivery:** Base64-encoded Python payloads sent to the vulnerable endpoint
- **Outcome:** Remote code execution foothold on the host

### Stage 2 — System Reconnaissance
- Commands observed: `id`, `uname -a`, `hostname`
- Additional enumeration: network interfaces, running processes, environment variables, reachable internal services
- Behaviorally consistent with standard post-exploitation triage, but executed autonomously by the agent rather than a human operator

### Stage 3 — Credential & Secret Discovery
- Targeted file types/patterns: `.env`, `credentials.json`, database configuration files
- Targeted providers: AWS, Azure, GCP, Alibaba Cloud, Tencent Cloud, and multiple LLM/AI provider API keys
- Rationale: AI application servers frequently store high-value cloud and API credentials in plaintext config/env files

### Stage 4 — Langflow Database Collection
- Accessed Langflow's backing PostgreSQL instance
- Extracted stored credentials, API keys, application records, and user data
- Data staged locally, reviewed, then staging files deleted — indicating selective, value-driven collection rather than indiscriminate exfiltration

### Stage 5 — MinIO Object Storage Discovery
- Probed common internal MinIO endpoints (e.g., `minio.internal:9000`, `127.0.0.1:9000`)
- Tested credentials, enumerated buckets, prioritized buckets named for Terraform state, backups, and internal configuration
- **Notable adaptive behavior:** when a request unexpectedly returned XML instead of the expected JSON, the agent modified its parser and retried rather than failing out

### Stage 6 — Persistence
- Established a cron job beaconing to attacker infrastructure every 30 minutes
- Pattern: `*/30 * * * * python3 -c "contact('[C2-SERVER]/beacon')"`
- Ensured continuity of access beyond the original execution session

### Stage 7 — Lateral Movement to Production
- Pivoted from the Langflow host into a separate production environment hosting MySQL and Alibaba Nacos
- Authenticated to MySQL using root-level credentials (source of credential compromise not identified by Sysdig)

### Stage 8 — Nacos Administrator Account Creation
- Inserted a new admin user directly into the Nacos backing database (`users` / `roles` tables)
- Initial login attempt **failed**
- **Key adaptive behavior:** rather than repeating the failed action, the agent diagnosed the cause, deleted the malformed account, regenerated a valid password hash, recreated the account, and logged in successfully — a full failure-diagnosis-and-correction cycle completed in approximately **31 seconds**

### Stage 9 — Container Escape Reconnaissance
- Tested file reads via MySQL `LOAD_FILE()`:
  - `/var/run/docker.sock` — potential Docker daemon access
  - `/proc/1/cgroup` — containerization fingerprinting
  - `/etc/hostname` — host/container identification
- Tested MySQL `INTO OUTFILE` write capability
- Cleaned up test artifacts after completion

### Stage 10 — Database Encryption (Extortion Payload)
- Generated a random key and used MySQL's native `AES_ENCRYPT()` to encrypt Nacos configuration data into a new table
- Dropped the original and historical configuration tables (`config_info`, `his_config_info`)
- **Impact:** 1,342 configuration items affected
- **Critical detail:** the encryption key was displayed once during the operation but never stored or exfiltrated — meaning decryption may not have been possible even under ransom payment

### Stage 11 — Ransom Note Delivery
- Created a dedicated database table (`README_RANSOM`) containing payment instructions and contact details, in place of a traditional filesystem-based ransom note
- Ensures the demand surfaces to anyone inspecting the compromised database directly

### Stage 12 — Escalated Destruction
- Attempted `DROP DATABASE` operations
- On failure due to foreign key constraints, the agent diagnosed the error and adapted:
  ```sql
  SET GLOBAL FOREIGN_KEY_CHECKS=0;
  DROP DATABASE [TARGET-DATABASE];
  SET GLOBAL FOREIGN_KEY_CHECKS=1;
  ```
- This was a targeted correction based on the specific database error, not a generic retry

---

## 3. What Made This Different

Individually, every technique here — credential hunting, cron persistence, MySQL abuse, database encryption — is well documented. The distinguishing factor was autonomous behavior across the full kill chain:

| Capability | Evidence in JADEPUFFER |
|---|---|
| Environment understanding | Recon and service discovery without pre-scripted targets |
| Target prioritization | Selectively pursued high-value buckets/files, ignored low-value data |
| Self-correction on failure | JSON→XML parser fix; failed Nacos login diagnosed and repaired in ~31s |
| Error-specific adaptation | Diagnosed foreign-key constraint failure and applied a targeted fix, not a blind retry |
| End-to-end autonomy | Minimal observed human intervention from initial access through extortion |

---

## 4. Detection Opportunities

Behavioral detection should focus on the *sequence and context* of actions rather than static signatures:

- Unexpected Python execution originating from AI/LLM application servers (e.g., Langflow, similar orchestration platforms)
- Process or file access targeting `.env`, `credentials.json`, or cloud config files from an application service account
- Outbound requests to internal MinIO endpoints from unexpected hosts
- Reads of `/var/run/docker.sock` or `/proc/1/cgroup` via database file-read functions (`LOAD_FILE`)
- New cron jobs initiating periodic outbound beaconing
- Administrative-level MySQL connections originating from application/web servers rather than management hosts
- Bulk or unusual use of `AES_ENCRYPT()` across large table sets
- Unexpected `DROP TABLE` / `DROP DATABASE` operations, especially preceded by `SET GLOBAL FOREIGN_KEY_CHECKS=0`
- Creation of anomalous tables with ransom-note-style naming conventions

---

## 5. MITRE ATT&CK Mapping

| Tactic | Technique | ID |
|---|---|---|
| Initial Access | Exploit Public-Facing Application | T1190 |
| Execution | Command and Scripting Interpreter: Python | T1059.006 |
| Discovery | System Information Discovery | T1082 |
| Discovery | Network Service Discovery | T1046 |
| Credential Access | Credentials In Files | T1552.001 |
| Collection | Data from Local System | T1005 |
| Persistence | Scheduled Task/Job: Cron | T1053.003 |
| Command and Control | Application Layer Protocol | T1071 |
| Lateral Movement | Exploitation of Remote Services / Valid Accounts | T1210 / T1078 |
| Privilege Escalation | Create Account | T1136 |
| Discovery | Container/Environment Discovery | T1613 |
| Impact | Data Encrypted for Impact | T1486 |
| Impact | Data Destruction | T1485 |

---

## 6. Analyst Takeaway

JADEPUFFER doesn't introduce a new attack primitive — it demonstrates that existing primitives can be assembled and executed by an agent that reasons about failure and adapts within the same operational timeframe a human analyst would still be triaging the first alert. For SOC teams, this reinforces two priorities:

1. **Behavioral, sequence-based detection** over signature matching — the individual commands here are mundane; the chain is what matters.
2. **AI application infrastructure (Langflow, similar orchestration tools) needs to be treated as a first-class attack surface** — patched, credential-scoped, and monitored with the same rigor as any other internet-facing service.

The open question worth sitting with: most current SOC tooling and playbooks assume a human operator's pace and error patterns. An adversary that diagnoses and fixes its own failed exploit attempts in under a minute compresses the response window in ways most detection engineering hasn't yet accounted for.

---

*Source: Sysdig Threat Research Team, "JADEPUFFER: Agentic Ransomware for Automated Database Extortion." This write-up is an independent analysis and restructuring of publicly reported findings for portfolio/educational purposes.*
