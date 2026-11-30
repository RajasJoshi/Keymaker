# Compliance mapping

How Keymaker relates to GDPR, HIPAA, SOC 2 Type II, UK Cyber Essentials and
US privacy and device-security law: what the product contributes, with
evidence in this repository, and what an operator still has to add.

**Read this first.**

* This is a technical mapping, not legal advice.
* None of these frameworks certifies software. GDPR, HIPAA and US privacy law
  bind the organisations that process data. SOC 2 Type II is an auditor's
  opinion on an organisation's controls operating over 6–12 months, and Cyber
  Essentials certifies an organisation's in-scope devices. A product can only
  make those easier to meet, and supply evidence.
* Keymaker is a **demo**. Its CA private key is public (`demo/pki/`, R6) and
  the `teton-compute` package installs one shared demo identity and setup
  code. Several requirements below are met only once those are replaced
  (§8).

Risk IDs (R…), goals (G…) and invariants refer to `docs/SECURITY_MODEL.md`.

## 1. Summary

| Framework | Applies to | Keymaker's contribution | Main gaps |
|---|---|---|---|
| GDPR | the operator, as controller or processor | data minimisation and protection by design; strong security of processing | DPIA, records of processing, retention, processor agreements, breach procedure |
| HIPAA Security Rule | covered entities and business associates; Keymaker handles no ePHI | transmission security, integrity, audit, unique device identity | technician authentication (R2), network segmentation (R17), risk analysis, BAAs |
| SOC 2 Type II | the operating organisation, audited over time | evidence for change management, secure development, vulnerability management and release integrity | repository settings (R21), policies, access reviews, incident response, vendor management, evidence over the period |
| UK Cyber Essentials | the organisation's in-scope devices (computes, technician laptops) | no default admin credentials in production, no inbound services, least privilege, an audit tool | demo identity, host firewall, update process within the deadline, malware protection, platform hardening (R19) |
| US law (FTC Act, state IoT and privacy laws, NIST IoT baseline) | manufacturer and operator | per-device credentials, device identity, data protection, logging, SBOM, vulnerability disclosure (`SECURITY.md`) | demo identity, software update mechanism, support period |

## 2. What Keymaker holds

Everything below is technical; Keymaker has no field for a person, a room or
clinical data (G13, enforced by `Receipts.ResultsAndExportsCarryOnlyTechnicalFields`).

| Data | Where | Personal data? | Retention today |
|---|---|---|---|
| Site Wi-Fi password | typed by the technician; in memory only on the provisioning device; NetworkManager's root-only file on the compute | no (a credential), but a security asset | until the compute is reset |
| Setup code | the removable setup card only; memory during a session | no | the card's life; Keymaker keeps no copy (R11) |
| Device identity (key, certificate, SPAKE2+ record) | the compute (`/var/lib/keymaker/identity`) | no | the device's life |
| Receipts and CSV exports: device ID, SSID, IP and router address, reachability, boot ID, uptime, receive time, certificate serial | the technician's device (`~/.local/share/keymaker/receipts`) | not on their own; **can become personal data** when the operator links a device ID or IP address to a resident or room | **none defined** (gap: §3) |
| Journal lines on the compute | systemd journal | no (tested: no secrets, no personal data) | the journal's configuration |
| Bluetooth addresses | the air | the technician's laptop uses private, rotating addresses when its Bluetooth is set up for them (G11, `GUIDE.md` §3); the compute's ID is public | — |

## 3. GDPR

| Article | Requirement | Keymaker | Operator |
|---|---|---|---|
| 5(1)(c) | data minimisation | only technical fields; no person, room or free text (G13, R20) | keep it that way when integrating |
| 5(1)(e) | storage limitation | — | **set a retention period** for receipts and CSV exports, and delete them after it |
| 5(1)(f), 32 | integrity, confidentiality, security of processing | SPAKE2+ with device certificates, AES-256-GCM records, forward secrecy, per-device secrets (G1–G8); secrets never logged (invariant 6, tested) | platform hardening (R19), access control on technician devices |
| 25 | data protection by design and by default | offline, no cloud, nothing to store about people; Bluetooth off once provisioned | — |
| 28 | processors | — | data processing agreements with installers and manufacturing partners |
| 30 | records of processing | §2 is the inventory for this component | include it in the records |
| 33, 34 | breach notification | signed receipts and the journal help reconstruct events | a breach procedure |
| 35 | data protection impact assessment | this document and `SECURITY_MODEL.md` are inputs | a DPIA for the **wider care-room system**, which processes health data even though Keymaker does not |

## 4. HIPAA Security Rule

Keymaker never sees ePHI, but its computes join the networks of covered
entities, so the technical safeguards apply to how it behaves on them.

| Section | Safeguard | Keymaker | Gap / operator |
|---|---|---|---|
| §164.308(a)(1)(ii)(A) | risk analysis | `SECURITY_MODEL.md` (threats, adversaries, risk register) | include it in the entity's risk analysis |
| §164.308(b), §164.314(a) | business associate contracts | — | BAAs where the operator is a business associate |
| §164.310(d) | device and media controls | secrets at rest documented (`COMPUTE.md` §7.1); `keymaker-compute-audit` | encrypted storage, signed boot, disposal of computes (R19) |
| §164.312(a)(1), (a)(2)(i) | access control, unique identification | each compute has a unique certificate; reset only for root / `keymaker-admin` (G15) | **unique technician identification**: designed (technician certificates, `PROTOCOL.md` §16, R2), not built |
| §164.312(b) | audit controls | signed receipts verifiable offline (`verify-receipts`), journal events | retention and review of receipts and logs |
| §164.312(c) | integrity | signed results bound to the session (G7); commit only on confirmation (G16) | — |
| §164.312(d) | person or entity authentication | entity: device certificate plus SPAKE2+ (G2) | person: R2 (designed) |
| §164.312(e) | transmission security | encrypted on BLE twice (link + records); credentials delivered only to the genuine compute | the site network itself: an isolated SSID or VLAN for computes, as one compute's Wi-Fi password opens that network (R17, `COMPUTE.md` §5.6); 802.1X designed (`PROTOCOL.md` §17) |

## 5. SOC 2 Type II (Trust Services Criteria)

| Criteria | Topic | Evidence in this repository | Operator |
|---|---|---|---|
| CC3.1–CC3.4 | risk assessment | `SECURITY_MODEL.md`: assets, adversaries, risk register with status | review it on a schedule |
| CC6.1 | logical access | least privilege on the compute (D-Bus policy, dedicated `keymaker` user, systemd sandbox, `COMPUTE.md` §9) | **R21**: two-factor authentication, branch protection, required review, protected tags (`RELEASE.md` §1.3); access reviews |
| CC6.6, CC6.7 | boundary protection, transmission | no inbound service; encrypted provisioning; private configurator addresses where configured (G11) | site firewalling and segmentation |
| CC6.8 | unauthorised or malicious software | attested releases, `SHA256SUMS`, SBOMs (SPDX 3.0.1), SHA-pinned actions | verify attestations before installing; allow-list software on devices |
| CC7.1 | vulnerability and configuration monitoring | CodeQL, clang-tidy, sanitizers, fuzzing, Dependabot on every change; `keymaker-compute-audit` | act on findings; monitor deployed computes |
| CC7.2–CC7.5 | monitoring, incident response, recovery | journal events, signed receipts, the evidence procedure (`docs/EVIDENCE.md`), a vulnerability disclosure route (`SECURITY.md`) | incident response plan |
| CC8.1 | change management | pull requests, CI gates, draft releases reviewed by a maintainer, the `release` environment approval | keep the records for the audit period |
| CC9.2 | vendors and business partners | supply-chain design: keys made on the compute (R18), codes not kept (R11) | due diligence and contracts with manufacturing partners |

A Type II report needs these controls **operating over the whole period**,
with evidence; the repository shows the controls exist, not that they ran.

## 6. UK Cyber Essentials

Scope: the operator's computes and technician laptops. The five technical
controls (check the current NCSC requirements for exact wording):

| Control | Keymaker | Gap / operator |
|---|---|---|
| Firewalls | Keymaker opens no network listener; BLE only while unprovisioned | a host firewall on the compute (default deny inbound); boundary firewall on site |
| Secure configuration | no default administrative password in Keymaker; reset needs root or `keymaker-admin`; `keymaker-compute-audit` reports SSH password login, serial console, USB/network boot, unencrypted storage | **replace the demo identity** (a shared default credential) with `factory personalize` / `enroll`; fix what the audit reports |
| Security update management | versioned, attested packages | **an update process for installed computes** that meets the deadline for high and critical fixes (unattended upgrades or fleet updates); keep the OS supported |
| User access control | dedicated service user; privileged actions only for root / `keymaker-admin` | named accounts, least privilege and MFA where required on technician laptops |
| Malware protection | — | application allow-listing or anti-malware on in-scope devices |

## 7. US privacy and device-security law

| Source | Requirement | Keymaker | Gap |
|---|---|---|---|
| California SB-327 (Civ. Code §1798.91.04), Oregon HB 2395 | "reasonable security" for connected devices; a preprogrammed password must be unique per device | `factory personalize` / `enroll` give every compute its own setup code and key | the **demo identity shares one code**: never ship it |
| FTC Act §5 | reasonable security, no deceptive claims | the security model states claims with their tests and limits | keep public claims within the evidence |
| HIPAA | see §4 | | |
| NIST IR 8259A core baseline | device identification | unique certificate per compute | — |
| | device configuration | `compute.conf`, reset by administrators only | authenticated remote configuration (R4, designed) |
| | data protection | encryption in transit; secrets at rest documented | storage encryption, TPM key (R5, R19) |
| | logical access to interfaces | encrypted GATT characteristics, D-Bus policy, setup window | technician authentication (R2) |
| | software update | packages and attested releases | **no update mechanism on installed computes** |
| | cybersecurity state awareness | journal events, status interface, signed receipts | central monitoring |
| FCC US Cyber Trust Mark (NIST IR 8425), voluntary | the baseline above plus disclosure and support information | SBOMs, threat model, public specification, a disclosure policy (`SECURITY.md`) | a declared support period in years (today: the latest release only) |
| State privacy laws (CCPA/CPRA and others), breach notification laws | apply to personal information | Keymaker holds none of its own (§2) | the wider system's obligations |

## 8. Before production

Product (this repository):
1. Production CA in an HSM; computes personalised (`enroll` + `factory
   personalize --csr`); never install the demo identity or
   `keymaker-demo-factory` (R6, R18).
2. A software update path for installed computes.
3. Technician certificates (R2, `PROTOCOL.md` §16) where person-level
   authentication is required.
4. 802.1X EAP-TLS (R17, `PROTOCOL.md` §17), or document the isolated-network
   requirement in every deployment.
5. A declared support period (`SECURITY.md` already gives the disclosure route
   and supports only the latest release).

Platform:
6. Encrypted storage, signed boot, closed ports, a TPM-held key, a host
   firewall (R5, R19); `keymaker-compute-audit` with no RISK.

Operator:
7. Retention period for receipts and exports; DPIA; records of processing;
   processor agreements and BAAs; incident response; access reviews.
8. Repository settings for releases (R21, `RELEASE.md` §1.3) and evidence
   kept over an audit period.

## 9. Keeping this current

Update this document with any change to what Keymaker stores (§2), to a
control it relies on, or to a risk-register decision, in the same change as
`SECURITY_MODEL.md`.
