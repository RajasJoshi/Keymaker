# Keymaker security model

This document says what Keymaker protects, from whom, under which assumptions,
how each protection is achieved, how each one is verified, and what risk
remains. It is the reference for security decisions; `docs/PROTOCOL.md` stays
the normative wire specification, and its §15 threat table is a summary of
section 6 here (PROTOCOL §15.1 points to the risk register in section 11).

It follows Teton's device security threat model and principles (brief
physical access, supply chain, fleet effects, privacy; minimise what the device
knows, assume physical access, each device its own trust boundary, integrate
safely, transparency over obscurity). Section 14 maps each one to Keymaker.

**Status:** v1. Everything described as a *control* is specified in
`PROTOCOL.md` and implemented; **designed** means specified (`PROTOCOL.md`
§16, §17) but not implemented; **production** marks what a real deployment
adds beyond this demo (section 11).

## Contents

1. [Scope](#1-scope)
2. [System, actors and trust boundaries](#2-system-actors-and-trust-boundaries)
3. [Assets](#3-assets)
4. [Assumptions](#4-assumptions)
5. [Adversaries](#5-adversaries)
6. [Security goals and how they are met](#6-security-goals-and-how-they-are-met)
7. [Defence in layers](#7-defence-in-layers)
8. [Security invariants](#8-security-invariants)
9. [Secrets and keys: life cycle](#9-secrets-and-keys-life-cycle)
10. [What each adversary can achieve](#10-what-each-adversary-can-achieve)
11. [Residual risk register](#11-residual-risk-register)
12. [Assurance: how the model is verified](#12-assurance-how-the-model-is-verified)
13. [Keeping this model current](#13-keeping-this-model-current)
14. [Alignment with Teton's device security principles](#14-alignment-with-tetons-device-security-principles)
15. [An attacker's view](#15-an-attackers-view)
16. [Fixing for production: what freezes at manufacture](#16-fixing-for-production-what-freezes-at-manufacture)
17. [Removing brute force of the setup code](#17-removing-brute-force-of-the-setup-code)

---

## 1. Scope

**In scope:** getting site Wi-Fi credentials from a technician to one specific
Teton compute over BLE, with no internet, no cloud and no shared network at the
start; the factory steps that create each compute's identity; the compute's
provisioning state machine, its setup window and its local administration
interface (`Reset()`, `OpenSetupWindow()`); the technician front ends (the
`keymaker` CLI wizard and JSON mode, and `keymaker-gui`, which drives the JSON
mode); provisioning receipts, their verification and CSV export; site profiles
(designed, encryption implemented in the core, not used by any front end); the
software that implements all of it and how it is built, attested and shipped;
the privacy of the people in the rooms where computes are installed, as far as
anything Keymaker handles, stores or emits is concerned; and the site network,
as far as a provisioned compute could become a way into it.

**Out of scope:** the security of the site Wi-Fi network itself after the
compute joins it; the compute's other software and its use of the network
afterwards; physical tampering beyond copying the storage or using exposed
ports; attacks on the silicon (fault injection, side channels on the radio
chip); a technician laptop that is already compromised while it is being used
(it holds the credentials in clear by design).

---

## 2. System, actors and trust boundaries

```mermaid
flowchart LR
    subgraph FAC["Factory (trusted, offline)"]
        CA["Teton CA private key<br/>(demo: public)"]
        PERS["keymaker factory personalize"]
    end
    subgraph IT["Site IT (trusted)"]
        PROF["site profile<br/>(designed only)"]
    end
    subgraph TECH["Technician laptop (trusted while in use)"]
        GUI["keymaker-gui<br/>(no protocol or crypto code)"]
        CLI["keymaker CLI / JSON mode<br/>pinned CA certificate"]
        REC["receipts folder"]
    end
    subgraph REL["GitHub (trusted to build releases)"]
        CI["CI + release workflow<br/>attestations, SHA256SUMS, SBOM"]
    end
    AIR(["BLE air<br/>UNTRUSTED"])
    subgraph GW["Compute (trusted platform)"]
        AGENT["keymaker-compute agent"]
        STORE["/var/lib/keymaker<br/>key, certificate, SPAKE2+ record,<br/>attempt counter, state"]
        NM["NetworkManager<br/>(stores the Wi-Fi password)"]
        ADM["status service (D-Bus)<br/>Reset / OpenSetupWindow:<br/>root or keymaker-admin"]
    end
    LABEL[/"device label (ID only)"/]
    CARD[/"removable setup card<br/>ID + setup code"/]
    WIFI(["site Wi-Fi"])
    AUD["auditor<br/>verify-receipts, export-csv"]

    PERS -- "certificate, record<br/>(the key is made on the compute)" --> STORE
    PERS -- "prints" --> LABEL
    PERS -- "prints" --> CARD
    CA -- "signs device certificate" --> PERS
    PROF -.->|"file + passphrase<br/>(separate channels)"| CLI
    CARD -- "scanned or typed" --> CLI
    GUI -- "JSON on stdin/stdout<br/>(secrets only on stdin)" --> CLI
    CLI <--> AIR <--> AGENT
    AGENT --> STORE
    ADM --> AGENT
    AGENT -- "credentials" --> NM --> WIFI
    CLI -- "signed receipts" --> REC --> AUD
    CI -- "packages" --> TECH
    CI -- "packages" --> GW
```

| Actor | Trusted for | Not trusted for |
|---|---|---|
| Factory | signing each compute's certificate request, printing its label and setup card; keeping the CA key | seeing device keys (enrolled computes keep theirs, R18) or keeping codes (R11) |
| Site IT | choosing the site credentials (and, if adopted, the profile passphrase) | — |
| Technician | holding setup cards; operating the CLI or GUI | being the only person who ever sees a card (cards pass warehouse staff and couriers; the installed compute shows only its ID: R16) |
| Technician laptop | protecting secrets while keymaker runs | anything after it is lost or stolen (only receipts remain, which hold no secret) |
| Compute platform (OS, kernel, BlueZ, NetworkManager) | running the agent faithfully; root-only file permissions | resisting someone with physical access to its storage or ports (R5, R19) |
| Compute administrator (root or the `keymaker-admin` group, or the compute application acting for it) | calling `Reset()` and `OpenSetupWindow()` | — (only local and authorised: R4) |
| GitHub (repository, Actions, Sigstore) | building releases from the tagged commit and attesting them | — (a compromise there is R21) |
| BLE air | nothing | everything: any byte can be read, changed, injected, replayed or dropped |
| Auditor | checking receipts | — |
| People in the room (residents, patients, visitors, staff) | nothing: they are the people the system must protect | not touching the device; they may get brief, opportunistic access to it |

**Trust boundaries** (where input must be treated as hostile):

* **B1, the air.** Everything the CLI and the agent receive from each other.
* **B2, the setup card.** Text scanned or typed by a person; parsed strictly.
* **B3, the site profile file** (designed). Could be damaged or forged;
  authenticated decryption decides (fuzzed: `fuzz_profile`).
* **B4, the compute's storage.** Trusted for integrity while the device is
  under our control; assumed readable by anyone who takes the storage (A4).
  What that gives away: `COMPUTE.md` §7.1.
* **B5, released software.** What runs on computes and laptops must be what CI
  built from the tagged commit (G12, R13, R21).
* **B6, the compute's local administration interface.** The D-Bus status
  service accepts `Reset()` and `OpenSetupWindow()` only from root or the
  `keymaker-admin` group; everyone else may only read status.
* **B7, receipt files.** `verify-receipts` and `export-csv` read files anyone
  with access to the folder could have edited: size-limited (64 KiB), parsed
  strictly, verified, and printed through `terminal_safe` (no terminal escape
  sequences) and CSV formula defusing.

---

## 3. Assets

| ID | Asset | Must stay | Where it lives |
|---|---|---|---|
| S1 | Site Wi-Fi credentials (SSID, password) | **confidential**; delivered intact | technician's prompt (CLI) or password field (GUI, passed on keymaker's stdin), CLI memory, encrypted records, compute agent memory, NetworkManager's root-only connection file (plain text: R14, R17); site profile (designed, encrypted) |
| S2 | Setup code (10 digits) | confidential to card holders | the removable setup card only (R16); CLI memory during a session |
| S3 | SPAKE2+ record (w0, L) | confidential | compute storage |
| S4 | Device private key | confidential, never leaves the device | compute storage, or its TPM or token (R5); generated on the compute by `enroll` (R18) |
| S5 | Teton CA private key | confidential (production); **public in the demo** | factory |
| S6 | Site-profile passphrase (designed) | confidential to authorised technicians | people; never stored by Keymaker |
| S7 | Session keys (K_shared, k_c2d, k_d2c, confirmation keys) | confidential, per session | memory only, wiped |
| S8 | Signed provisioning results (receipts) | **authentic**, bound to one session | receipts folder (written without overwriting, durably), CSV exports |
| S9 | Compute's network configuration | **integrity**: it must join only the network the technician chose, and keep it only once the technician confirmed it | NetworkManager |
| S10 | Attempt counter and lock state | **integrity**: cannot be reset or rolled back by an attacker | compute storage |
| S11 | Provisioning availability | available to legitimate technicians | — |
| S12 | Technician location privacy | not trackable between sites by radio address | laptop Bluetooth address |
| S13 | Software integrity | what runs is what was built from reviewed code | packages, CI, release attestations |
| S14 | The site network | not reachable through a compromised Teton device beyond what that device itself is allowed | site infrastructure |
| S15 | Privacy of the people in the room | Keymaker handles, stores and emits **no** personal or clinical data | — (nothing to store, by design) |

---

## 4. Assumptions

If an assumption fails, the listed goals can fail. Each is a deliberate choice,
not an oversight.

| ID | Assumption | If it fails |
|---|---|---|
| AS1 | Computes sit in semi-monitored care rooms. Residents, visitors and staff can get **brief, opportunistic physical access**: look at it, photograph it, unplug and replug it, press what can be pressed, plug into what is exposed. That must not be enough to provision it, open it, extract anything, or switch it into another mode. Capable attackers with tools and time are possible but imply a broader breach at the site. | Any design that relies on more (a private label, an unreachable button, an unexposed SD card) fails in that part: R16 (setup code on the outside), R4 (reset modes), R19 (local interfaces) |
| AS2 | The technician's laptop is not compromised while keymaker runs. | S1 and S2 are exposed on that laptop (out of scope) |
| AS3 | The compute's OS enforces root-only file permissions and is not remotely compromised during provisioning. | S3, S4, S10 and the stored S1 exposed (A4) |
| AS4 | OpenSSL's random generator is properly seeded on both sides. | Every key and IV becomes predictable; all goals fail |
| AS5 | OpenSSL, BlueZ, the kernel and NetworkManager behave as documented. | Depends on the bug; the Keymaker layer limits what a link-layer bug can expose |
| AS6 | The factory protects the CA key and does not leak setup codes. In the demo the CA key is public on purpose. | CA leak: certificates can be minted, but credentials still need each device's record (G2 holds). Code leak: affected computes can be provisioned by anyone (R11) |
| AS7 | The configurator's clock is roughly right (certificate validity checks; receipts are re-checked at the time they arrived). The compute has **no** trusted clock. | Wrong laptop clock: valid certificates refused or expired ones accepted. The compute never relies on absolute time except for the lock, which cannot be shortened by moving its clock back |
| AS8 | If site profiles are adopted, the passphrase is shared only with authorised technicians and is at least 12 characters. | The profile file can be decrypted by whoever has both |
| AS9 | The technician's Bluetooth adapter supports LE Secure Connections and a 16-byte key, and keymaker's own BlueZ agent is used. The compute runs BlueZ `SecureConnections = on`, not `only` (`only` admits only authenticated pairing, which a headless compute cannot offer), so **the compute cannot refuse LE Legacy Pairing itself**. | A legacy-paired link can be decrypted from a recording; only the link layer is lost, L2 and L3 still protect everything (R22) |
| AS10 | Each site runs its own network under its IT team's rules; Teton devices must fit them and never become a source of risk for the site. | A compromised compute could become a way into the site network (R17) |
| AS11 | Manufacturing involves external partners; components and personalisation steps pass through several hands and can be manipulated. | Identities or codes could be copied at the factory (R18) |
| AS12 | The GitHub repository, its maintainers' accounts, GitHub Actions and Sigstore are not compromised. Third-party actions are pinned by commit SHA. | Malicious packages could be built and attested as genuine (R21) |

---

## 5. Adversaries

| ID | Adversary | Capabilities | Typical example |
|---|---|---|---|
| A1 | Passive radio eavesdropper | records all BLE traffic in range, including joining an established connection mid-way; unlimited offline computation | a software-defined-radio sniffer near the install site |
| A2 | Active radio attacker | everything A1 can, plus relaying (man in the middle), injecting, replaying, dropping, jamming; can run a fake compute or a fake configurator; can pair with LE Legacy Pairing | a laptop with a BLE dongle in the car park |
| A3 | Setup-card holder | knows one or more computes' ID and setup code | warehouse staff, a courier, a photo of a setup card |
| A4 | Compute thief | root on, or a copy of the storage of, one compute: its key, certificate, record, counter and the site Wi-Fi password | a stolen or decommissioned device, an SD card pulled out |
| A5 | Laptop thief | a technician's laptop at rest: receipts, CSV exports (site profile files, if adopted) | laptop left in a car |
| A6 | Rogue or former technician | has seen setup cards (and knows site-profile passphrases, if adopted) | someone who left the company |
| A7 | CA compromise | can issue any certificate under the Teton CA | leaked factory key (always true for the demo CA) |
| A8 | Supply-chain attacker | tampers with packages, the build, a dependency or a workflow action | malicious update, compromised dependency, a moved action tag |
| A9 | Opportunistic person in the room | brief physical access, no tools or time: reads and photographs anything on the outside, unplugs and replugs, presses buttons, plugs a USB stick or cable into an exposed port, pulls an exposed SD card | a curious visitor |
| A10 | Manufacturing partner insider | sees whatever is generated or printed at the personalisation station: codes, cards and, in the demo flow, keys | a contract manufacturer's employee |

Combinations are considered where they matter (for example A2 + A3, A9 + A3).

---

## 6. Security goals and how they are met

Each goal lists the controls that achieve it, where they are specified, and the
tests that prove them. GoogleTest names are `Suite.Test`; ctest-only entries
(`Cli.EndToEnd`, `Gui.Driver`, `Compute.PythonConfiguratorOverSim`,
`ComputeDbus.StatusService`) run Python or D-Bus harnesses.

### G1. Wi-Fi credentials stay confidential end to end

Only the technician's keymaker process and the genuine compute's agent ever see
S1 in clear.

* **Controls:** Keymaker record encryption with keys only the two ends can
  compute (PROTOCOL §4.5, §5); BLE link encryption underneath (§2.5); records
  padded so lengths do not reveal the credentials (§5); credentials are sent
  only after G2 checks pass (§4.4); secrets held only in wiped memory types and
  never in errors or logs; the CLI and GUI never take a secret as a
  command-line argument or environment variable (the password and code come
  from a prompt or keymaker's stdin), and JSON-mode events never carry one;
  site profiles (designed) encrypted at rest (§11).
* **Tests:** `Session.FullProvisioningWithRetryAndNoPlaintextOnAir`,
  `EndToEnd.ProvisioningOverTheSimulatedLinkLeavesNoPlaintextOnAir`,
  `Session.RequestsRefusedBeforeSetupCodeAccepted`,
  `Session.RecordPaddingHidesCredentialLength`,
  `Session.ParseErrorsNeverEchoMessageContent`,
  `Session.SiteProfileRoundtripAndWrongPassphrase`, `Cli.EndToEnd` and
  `Gui.Driver` (no secret in the command line, JSON mode); CI greps every air
  capture for the demo password and code.

### G2. Only the genuine compute named on the setup card receives credentials

* **Controls:** before sending M4 the configurator checks, in order (§4.4): the
  certificate chains to the pinned CA, is valid now, is a device (not a CA)
  certificate with a P-256 key and no unknown critical extension, names
  exactly `Teton-<ID>`, matches the card's ID and is not revoked; the
  compute's signature over the transcript (M1, M2); and confirmV, which proves
  the compute holds the SPAKE2+ record for the card's code. A compute
  therefore needs **both** a CA-signed key for the card's ID **and** that
  ID's record.
* **Tests:** `Session.RogueCaDeviceIsRejectedBeforeAnythingSecretIsSent`,
  `Session.GenuineCertificateForAnotherDeviceIsRejected`,
  `Session.DeviceClaimingAnIdItsCertificateDoesNotNameIsRejected`,
  `Session.CaFlaggedCertificateIsRejected`,
  `Session.CertificateWithAnUnknownCriticalExtensionIsRejected`,
  `Session.CopiedCertificateWithoutThePrivateKeyIsRejected`,
  `Session.RevokedCertificateIsRejected`,
  `Session.ExpiredOrNotYetValidCertificateIsRejected`,
  `Session.WrongSetupCodeIsDetectedByTheConfiguratorAndCounted`,
  `EndToEnd.ConfiguratorSendsOnlyHelloToAFakeCompute`,
  `Factory.PersonalizedIdentityLoadsVerifiesAndCompletesTheHandshake`.

### G3. Only a setup-card holder can provision a compute (v1 authorisation)

* **Controls:** the compute accepts requests only after a correct confirmP,
  which proves knowledge of the setup code (§4, §6); the code exists only on
  the setup card; the compute listens only while its setup window is open (G10).
* **Limit:** in v1, *any* setup-card holder can provision (R2). The code is
  not on the installed compute (R16). Technician certificates, which would
  require an authorised person as well, are designed in `PROTOCOL.md` §16.
* **Tests:** `Session.ComputeRejectsAWrongConfirmationAndReportsAttemptsLeft`,
  `Session.RequestsRefusedBeforeSetupCodeAccepted`,
  `Session.LabelsAndSetupCodes`, `Engine.WrongSetupCodeFailsWithAuthFailed`.

### G4. Every message is authentic, fresh and in order

* **Controls:** the transcript hash covers the exact bytes of all four
  handshake messages and binds every key to them (§4.2, §4.5); records carry a
  strict counter, and their associated data includes direction, counter and
  transcript (§5); a fresh random IV per record from OpenSSL; at most 1000
  records per key; messages over 8192 bytes refused before any counter is
  used; strict, canonical parsing (duplicate JSON keys, deep nesting and
  non-canonical base64 rejected); plaintext errors refused once the channel is
  open.
* **Tests:** `Session.SwappedShareBreaksTheDeviceSignature`,
  `Session.ReplayedRecordIsRejected`, `Session.TamperedRecordIsRejected`,
  `Session.ReflectedRecordDoesNotDecrypt`,
  `Session.RecordIvComesFromOpenSslAndIsFreshEveryTime`,
  `Session.RecordsPerKeyAreLimited`, `Session.RecordPaddingIsStrict`,
  `Session.OversizedMessageIsRefusedWithoutUsingACounter`,
  `Session.VersionMismatchAndSecondHelloAreRejected`,
  `Session.ChunkFramingErrors`,
  `Session.JsonDuplicateKeysAndDeepNestingAreRejected`,
  `Session.PlaintextErrorAfterTheChannelIsOpenIsRejected`,
  `Base64.RejectsAnythingNonCanonical`.

### G5. The setup code cannot be guessed offline, and online guessing is bounded

* **Controls:** SPAKE2+ (RFC 9383) reveals nothing that lets a recorded
  session test a guess; hostile points (off-curve, identity, shares that
  cancel the blinding) are rejected; an active attacker gets one guess per
  connection, and only while the setup window is open; every answered M1 is
  counted **and saved before** confirmV leaves; the lock starts at 5 failures
  (30 s, doubling, 1 h cap), survives restarts and `reset`, and cannot be
  shortened by moving the compute's clock back; if the counter cannot be read
  or saved, even the right code is refused (§6). The record is derived with
  scrypt (N = 2^17, r = 8, p = 1, 128 MiB) from a 10-digit code (R1).
* **Limit:** a stolen record (A4) can still be brute-forced offline: 10^10
  codes × one 128 MiB scrypt run each, roughly a month on one high-end GPU per
  device (estimate, PROTOCOL §14). Keeping the record out of reach is R5;
  section 17 says how to remove the problem.
* **Tests:** `Spake2Plus.Rfc9383TestVector`,
  `Spake2Plus.ScryptMatchesRfc7914`,
  `Spake2Plus.RandomRunsAgreeAndDifferentCodesDoNot`,
  `Spake2Plus.HostileSharesAreRejected`,
  `Spake2Plus.SharesThatCancelTheBlindingAreRejected`,
  `Spake2Plus.InvalidRecordsAndScalarsAreRefused`,
  `Session.AbandonedHandshakeStillCostsAnAttempt`,
  `Session.CorrectCodeIsRefusedWhenTheAttemptCounterCannotBeSaved`,
  `Session.CorrectCodeIsRefusedWhenTheAttemptCounterCannotBeRead`,
  `Session.LockoutAfterFiveFailuresPersistsAndDoubles`,
  `ComputeFiles.AttemptCounterRoundTripsAndFailsClosedWhenDamaged`,
  `Compute.LockedOutComputeAnswersAndDisconnects`,
  `Compute.ResetReturnsToUnprovisionedAndKeepsTheAttemptCounter`; on
  hardware: `docs/EVIDENCE.md` E5.

### G6. Forward secrecy

A recording stays unreadable even if the setup code, the record or the device
key leak later.

* **Controls:** fresh random SPAKE2+ scalars per session, destroyed after it;
  no bond kept at the BLE layer, so every session pairs afresh with a new ECDH
  key (§2.5): the compute is bondable only while unprovisioned, deletes the
  configurator's bond when it disconnects and any leftover bond at startup,
  and re-pairing is never silently accepted.
* **Tests:** IV freshness: `Session.RecordIvComesFromOpenSslAndIsFreshEveryTime`.
  Scalar freshness: `Spake2Plus.RandomRunsAgreeAndDifferentCodesDoNot`
  asserts the prover's share differs on every run, and
  `Spake2Plus.TheVerifierShareIsFreshEveryRun` the compute's. No bond kept,
  fresh pairing and link encryption: hardware evidence (`docs/EVIDENCE.md`).

### G7. Outcomes are verifiable afterwards

* **Controls:** the compute signs each result over the session's transcript
  hash and the exact body bytes (§7.3); keymaker keeps the body, signature,
  transcript hash and certificate as a receipt, written to a temporary file,
  synced, then renamed into place without ever overwriting another receipt;
  `verify-receipts` re-checks every receipt offline with only the CA
  certificate, checks the certificate at the time the result arrived, and
  flags copies of the same signed result as duplicates; `export-csv` marks
  every row verified or not (and exits 1 if any is not), never overwrites an
  existing file, and defuses spreadsheet formulas. A receipt that cannot be saved is
  reported (`receipt_error`, exit 1), never silently lost.
* **Limit:** `received_at` is the configurator's own time and is not signed
  (the compute has no trusted clock and the configurator no key); editing it
  only moves the time at which the certificate's validity is checked (R23).
* **Tests:** `Receipts.AReceiptFromTheConfiguratorVerifies`,
  `Receipts.AnyChangeToWhatIsSignedIsDetected`,
  `Receipts.ADeviceFromAnotherCaFails`, `Receipts.ASignedFailureIsNotAReceipt`,
  `Receipts.TheCertificateIsCheckedWhenTheResultArrivedNotToday`,
  `Receipts.ACopiedReceiptIsADuplicate`,
  `Receipts.SavingNeverOverwritesAndKeepsSameSecondResults`,
  `Receipts.MalformedFilesFailWithAReason`,
  `Receipts.CsvQuotesFieldsAndDefusesFormulas`,
  `Receipts.TerminalOutputCannotCarryEscapeSequences`,
  `Engine.ProvisionsTheComputeAndReturnsAVerifiableReceipt`,
  `Vectors.DeviceCertificateAndSignatures`, `Cli.EndToEnd` (edited and copied
  receipts, unsaved receipt); fuzzing: `fuzz_receipt`.

### G8. A compromise stays local

* **Controls:** per-device key, certificate, code and record; the SPAKE2+ salt
  includes the device ID, so nothing can be precomputed across the fleet; a
  CA leak alone yields no credentials (G2). Exception: the site Wi-Fi password
  (G14, R17).
* **Tests:** `Spake2Plus.TheRecordIsBoundToTheDeviceId`,
  `Factory.TwoIdentitiesShareNothing`, `Factory.SetupCodesAreTenUniformDigits`.

### G9. Failures are safe

* **Controls:** every protocol error ends the session in `Closed` (only the
  encrypted answers `bad_request` and `no_result` keep it open); one generic error code goes to the peer, never details; the
  counter is fail-closed; a damaged state file stops the agent instead of
  guessing; AES-GCM never returns unauthenticated plaintext; OpenSSL failures
  that valid input cannot cause abort the process instead of continuing.
* **Tests:** the attack tests above all assert the session closes;
  `Session.EncryptedBadRequestKeepsTheSessionOpenOtherErrorsCloseIt`,
  `Compute.DamagedStateFileStopsTheStart`,
  `ComputeFiles.MissingOrInvalidIdentityIsReportedByFileName`; fuzzing
  (section 12) asserts no crash, leak or undefined behaviour on any input.

### G10. Provisioning stays available, within limits

* **Controls:** a **setup window**: an unprovisioned compute advertises only
  for 15 minutes (configurable 1–60) after boot, `reset` or an authorised
  `OpenSetupWindow()`, never opened over the radio (§2.1); handshake, idle and
  session timeouts (30 s / 120 s / 10 min); one configurator at a time, a second central is refused without disturbing the
  session; the lock is capped at 1 h and reports `retry_after`; Bluetooth is
  switched off once provisioned, so a provisioned compute offers no radio
  surface.
* **Limit:** anyone in range can jam, hold the single session slot during the
  window, or trigger the lock (R7).
* **Tests:** `Compute.SetupWindowClosesAfter15MinutesAndBluetoothGoesOff`,
  `Compute.ASessionIsNotCutShortWhenTheWindowExpires`,
  `Compute.OpenSetupWindowReopensAnUnprovisionedComputeOnly`,
  `Compute.ASecondCentralIsRefusedWithoutDisturbingTheSession`,
  `Compute.HandshakeMustFinishWithin30Seconds`,
  `Compute.IdleSessionIsClosedAfter120Seconds`,
  `Compute.FullProvisioningEndsProvisionedWithBluetoothOff`,
  `Engine.LockedOutComputeReportsWhenToTryAgain`.

### G11. Technicians are not trackable by radio address

* **Controls:** configurators should use resolvable private addresses (§2.5), a
  setting of the technician machine's bluetoothd (`Privacy = device`,
  `CONFIGURATOR.md` §5); the `keymaker` package does not set it. Without it the
  adapter's public address is visible on the air.
* **Limit:** computes advertise their ID during the setup window while
  unprovisioned; their identity is public by design (R8).

### G12. What runs is what was built

* **Controls:** CI builds every change with sanitizers, clang-tidy (every
  enabled check an error), CodeQL (security-extended, C/C++, Python and
  workflows), hardening checks and fuzzing. A `vX.Y.Z` tag runs the whole CI
  again, then attests every `.deb`, the Arch package, every SBOM and
  `SHA256SUMS` with Sigstore build provenance, and creates a **draft**
  release a maintainer reviews and publishes (`RELEASE.md`). Every third-party
  workflow action is pinned by commit SHA; Dependabot proposes updates for review.
* **Limit:** `apt` and `pacman` do not check attestations: the person
  installing runs `sha256sum -c` and `gh attestation verify` (RELEASE.md §3).
  There is no signed apt repository, builds are not reproducible, and the
  trust rests on GitHub and the maintainers' accounts (R21).
* **Tests:** CI itself; `scripts/check-hardening.sh` on every release binary
  (on Arch on the unstripped build, with the installed `.text` compared byte
  for byte); the release workflow refuses a tag that is not exactly the
  project version.

### G13. No personal or clinical data

Keymaker never needs to know who is in a room, so it must never hold it
(Teton principle: minimise what the device knows).

* **Controls:** device IDs are assigned at the factory, never derived from a
  room, a location or a person; the protocol has no field for people, rooms
  or clinical data; receipts hold the device ID, SSID, IP address, router
  address, reachability, boot ID, uptime and the configurator's receive time;
  the CSV export has exactly those columns plus verification status,
  certificate serial and file name, and no free-text field; BLE advertises
  only during the setup window of an unprovisioned compute and is off once
  provisioned, so an installed compute does not reveal its presence over the
  radio.
* **Rule for future changes:** any field a technician can fill in (an installer
  note, a location column) takes a room or asset code, never a resident's
  name; device names stay `Teton-XXXXXX` (R20).
* **Tests:** `Receipts.ResultsAndExportsCarryOnlyTechnicalFields` fails when a
  result field or a CSV column is added, so every addition gets a G13 review.

### G14. A compromised compute is not a key to the site network

* **Today:** every compute on a site holds the same site Wi-Fi password
  (WPA2/WPA3-Personal), which NetworkManager stores in plain text in a
  root-only file. Someone who extracts it from one compute (A4) can join that
  network. That breaks "each device its own trust boundary" for the site's
  network (R17). Keymaker refuses enterprise (802.1X) networks in v1 (they are
  reported as `enterprise` and answered with `unsupported_security`).
* **Controls:** deployment requirements in
  `COMPUTE.md` §5.6: Teton devices on their own SSID or VLAN, isolated from
  clinical systems, and per-device passphrases where the site's Wi-Fi offers
  them (works today: the technician types each compute's passphrase).
  `keymaker-compute-audit` warns about a shared password.
* **Designed, not built:** 802.1X EAP-TLS with each compute's own device
  certificate and key (`PROTOCOL.md` §17), which removes the shared secret.

### G15. Brief physical access is not enough

* **Controls today:** a provisioned compute has Bluetooth off and offers no
  provisioning mode; there is no button; `Reset()` and `OpenSetupWindow()`
  need root or the `keymaker-admin` group (D-Bus policy); the attempt counter
  survives power cycles and `reset`, so replugging gives no extra guesses.
* **The code is not on the device (R16):** the label on the compute carries
  only its ID; the code is on a removable setup card the installer takes
  away, so a photo of the installed compute plus a replug provisions nothing.
  Scanning the device label is refused with "scan the setup card".
* **Gaps:** the compute's storage and ports must not be reachable without
  opening it (R19; `keymaker-compute-audit` reports what is exposed); reopening
  provisioning on an installed compute is designed with technician
  certificates, never a button (R4, `PROTOCOL.md` §16).
* **Tests:** `ComputeDbus.StatusService` (`Reset()` and `OpenSetupWindow()`
  refused for a normal user, allowed for root),
  `Compute.StartWhenProvisionedKeepsBluetoothOffAndReappliesTheCountry`,
  `Session.TheDeviceLabelAloneCannotProvision`, `Cli.EndToEnd` (device label
  refused, factory writes the ID-only label and the card).

### G16. The compute keeps only a network a technician confirmed

* **Controls:** the compute commits (becomes `provisioned`) only when it
  receives `finish` after a signed success in the same session; a pending
  connection is rolled back after the 5-minute fail-safe or a reboot; a
  configurator that lost the link reconnects and confirms with `get_result`
  (§7.4, §7.6; Matter-inspired).
* **Tests:** `Compute.FinishWithoutFetchingTheResultDoesNotCommit`,
  `Compute.LinkLostBeforeFinishKeepsTheConnectionThenRollsBack`,
  `Compute.RebootDuringTheFailSafeRollsBack`,
  `Compute.ReconnectGetResultAndFinishCommitsThePendingConnection`,
  `Compute.AFailedRetryAfterASuccessDoesNotProvision`,
  `Compute.ANewSetWifiReplacesThePendingConnection`,
  `Engine.LinkLostBeforeFinishIsConfirmedWithGetResult`,
  `Engine.ByeLostAfterCommitIsReportedAsProbablyCommitted`.

---

## 7. Defence in layers

Each layer is designed so that the layers above still hold if it fails.

| Layer | What it is | Stops | If it fails |
|---|---|---|---|
| L0 Physical | compute installed by a technician; no button; only the device ID on the compute, the code on a removable card (R16); storage and ports behind the enclosure (R19, audited by `keymaker-compute-audit`) | brief opportunistic access (A9) | an exposed SD card or console port lets brief access copy the identity (R19) |
| L1 BLE link | LE Secure Connections (compute `SecureConnections = on`), Just Works, 16-byte key, no bond kept, encrypted characteristics, a private configurator address where set up (G11) | passive listeners (A1), including on metadata, when the configurator pairs with Secure Connections (keymaker always does) | a legacy-paired or broken link exposes only public handshake values and padded ciphertext; L2 and L3 still hold (R22) |
| L2 Handshake | SPAKE2+ (scrypt record) with the device certificate, signature over the transcript, persistent lockout, setup window | fake computes, man in the middle, offline guessing, unbounded online guessing (A2, A3 for impersonation, A7) | — (this is the root of the session's security) |
| L3 Records | AES-256-GCM, transcript-bound per-direction keys, counters, padding | reading, tampering, replay, reflection, length analysis | — |
| L4 Application | validation on both sides; credentials only in the `Ready` state; signed results; commit only on `finish` | malformed or unsupported credentials reaching NetworkManager; disputed outcomes; a compute stuck on an unconfirmed network | — |
| L5 Implementation | sans-IO core; `Result` errors; wiped secret types; strict parsers; Safe Buffers; sanitizers; fuzzing; hardening flags; CodeQL | memory-safety bugs, secret leaks through memory, logs or errors | the remaining risk is in OpenSSL, the OS and BlueZ (AS5) |
| L6 Life cycle | factory identity; one-way move to `provisioned`; BLE off afterwards; `reset` keeps identity and attempt counter; local administration only for root or `keymaker-admin` | a provisioned compute being re-provisioned over the air | recovery needs local administrator access today (R4) |
| L7 Supply chain | CI gates, CodeQL, SBOM, Sigstore attestations, `SHA256SUMS`, draft releases, SHA-pinned actions | tampered packages, for anyone who verifies before installing | R13 (installers must verify), R21 (GitHub trust) |

---

## 8. Security invariants

These must hold in every version. Each one is enforced by the state machines in
`keymaker_core` (and, for 9–11, the compute agent and the front ends) and
covered by tests; a change that breaks one is a security change and needs
review against this document.

1. **No credentials before full authentication.** The configurator seals
   `set_wifi` only in `Ready`, which it reaches only after the certificate,
   the signature and confirmV have all been verified and `auth_ok` has been
   received.
2. **No confirmation before the attempt is saved.** The compute sends M3
   (which carries confirmV) only after the incremented counter has been
   persisted. If saving fails, it sends nothing.
3. **No unauthenticated plaintext.** No decrypted byte is used before the
   AES-GCM tag has been verified; no record is accepted out of order.
4. **Keys belong to one handshake.** Every record key is derived from the
   transcript of all four handshake messages exactly as sent.
5. **One run, one secret.** SPAKE2+ scalars and session keys are never reused
   across sessions and are wiped when the session ends.
6. **Secrets never leave their types.** S1, S2, S3, S4 and S7 live only in
   `Secret`, `SecureBytes` or `SecretArray`; never in a long-lived
   `std::string`, an error message or a log line.
7. **Every failure closes.** There is no state from which an error leads
   anywhere but `Closed`, apart from the encrypted answers `bad_request` and
   `no_result` (PROTOCOL §7.5).
8. **A provisioned compute is silent.** Once provisioned, the compute has no
   GATT service and its Bluetooth adapter is off, until a local `reset` by an
   authorised administrator.
9. **Commit only on acknowledgement.** The compute keeps a new network only
   after `finish` following a signed success in the same session; anything
   else is rolled back after the fail-safe or a reboot.
10. **Reset never refunds guesses.** `reset` and reboots keep the attempt
    counter and lock.
11. **No secret in arguments or the environment.** The CLI and GUI read the
    Wi-Fi password and setup code only from a prompt or stdin; JSON-mode
    events never contain them.

---

## 9. Secrets and keys: life cycle

| Secret | Created | Stored | Known to | Lifetime | Rotation / revocation | Destroyed |
|---|---|---|---|---|---|---|
| CA private key (S5) | once, factory | factory (HSM in production) | factory | years | re-issue all devices; configurators pin the new CA | never in the demo (public) |
| Device private key (S4) | on the compute by `keymaker-compute enroll` (a file, or in a TPM or token, R5); the demo's station-generated flow remains (R18) | compute `/var/lib/keymaker/identity`: `device.key` (0600) or `device.key.uri` | the compute only (enrolled); the factory station for a moment (demo flow) | device lifetime | revoke its certificate serial (configurator denylist) | with the device |
| Device certificate | factory, signed by the CA | compute; sent in M2; copied into receipts | public | validity period | denylist by serial | — |
| Setup code (S2) | factory, 10 uniform random digits per device | the removable setup card only (R16); never kept by Keymaker or the factory (R11) | card holders | device lifetime | none in v1 (a lost card means re-personalising) | the station deletes it once the card is printed |
| SPAKE2+ record (S3) | factory, scrypt from code and ID | compute `/var/lib/keymaker/identity` (0600) | the compute | device lifetime | with a new code | with the device |
| (w0, w1) on the configurator | keymaker, from the setup card, each session | memory | keymaker | one session | — | wiped at session end |
| Session keys (S7) | each session | memory | the two ends | one session, at most 1000 records per direction | — | wiped at session end |
| Site credentials (S1) | site IT | typed by the technician (CLI prompt, or GUI field passed on stdin); NetworkManager connection file, root-only, plain text; site profile (designed, encrypted) | IT, technicians, every compute at the site | until the site changes them | each compute re-provisioned | wiped from Keymaker memory after use; NetworkManager's copy deleted by `reset` |
| Site-profile passphrase (S6, designed) | site IT | people | authorised technicians | until rotated | new profile and passphrase | — |
| Attempt counter (S10) | compute | compute `/var/lib/keymaker/attempts.json` (0600); TPM monotonic counter **proposed** (`COMPUTE.md` §7.1) | the compute | device lifetime | cleared only by a correct confirmation, never by `reset` | — |

---

## 10. What each adversary can achieve

| Adversary | Can | Cannot |
|---|---|---|
| A1 eavesdropper | learn that a session happened, when, the compute's ID, padded record sizes; read link-layer traffic of a session paired with legacy pairing (never keymaker's) | read the credentials or the code; test a code guess offline; decrypt later even if the code leaks |
| A2 active attacker | relay at the link layer (Just Works); make one code guess per connection while the setup window is open; jam; hold the single session slot; trigger the lock (≤ 1 h) | impersonate a compute or a technician; change, inject, replay or reorder messages unnoticed; obtain credentials; open the setup window over the radio |
| A3 setup-card holder | provision that compute onto a network of their choice during its setup window (v1, R2) | impersonate that compute to a technician (needs the device key); provision other computes |
| A2 + A3 | the same as A3 | intercept another technician's credentials for that compute (the certificate check stops a fake compute) |
| A4 compute thief | impersonate that one compute (unless its key is in a TPM, R5); recover its code by brute force (about a GPU-month, R1); read the site Wi-Fi password and join that network, which the requirements isolate (R17) | affect other computes' identities; precompute attacks for the fleet; learn anything about the people in the room |
| A5 laptop thief | read receipts and CSV exports (device IDs, SSIDs, IP addresses, times; no secrets); if site profiles are adopted, try passphrases offline at 600 000 PBKDF2 iterations each | read the Wi-Fi password (never stored on the laptop); provision without setup cards |
| A6 rogue technician | use setup cards they still have or photographed (no per-person revocation in v1) | act as a compute; provision computes whose cards they never saw |
| A7 CA compromise | issue certificates for any ID | obtain credentials without the target compute's record (G2) |
| A8 supply chain | ship modified packages to people who install without verifying; with a compromised maintainer account or workflow, produce attested malicious packages (R21) | pass `sha256sum -c` and `gh attestation verify` with packages not built by this repository's release workflow from the tagged commit; swap a pinned action by moving its tag |
| A9 opportunistic person | trigger the lock during installation; if the SD card or a console port is exposed, act as A4 (R19, reported by `keymaker-compute-audit`) | provision a compute (the code is not on it, R16); reset a provisioned one (Bluetooth off, no button, `reset` needs an administrator); learn anything about the people in the room from Keymaker (nothing is stored) |
| A10 manufacturing insider | see setup codes while cards are printed (R11: not kept); in the demo flow, the station-generated keys | copy device keys of enrolled computes (only certificate requests reach the station, R18) |

---

## 11. Residual risk register

Severity combines likelihood and impact for a production deployment: **High**
needs a decision before v1.0.0, **Medium** before production, **Low** is
accepted with monitoring.

| ID | Risk | Severity | Current state | Proposed treatment | Status |
|---|---|---|---|---|---|
| R1 | A stolen SPAKE2+ record yields the code by offline brute force | **Medium** | scrypt N = 2^17, r = 8, p = 1 and 10-digit codes: about a GPU-month per device | keep the record out of reach (R5); delete the record once provisioned; for new batches, a high-entropy secret on the card replacing the 10-digit code (both designed, §17; the second is frozen at manufacture, §16) | treated |
| R2 | Anyone holding a setup card can provision that compute | **Medium** | the setup code is the only authorisation in v1 | technician certificates: specified in `PROTOCOL.md` §16 (an operator technician CA, a signature over TH after `auth_ok`, `technician_required`, the technician in the receipt, a forward-only clock for validity); one new message, no handshake change | designed (`PROTOCOL.md` §16) |
| R3 | Unprovisioned computes accept sessions indefinitely | **Low** | 15-minute setup window after boot, `reset` or an authorised `OpenSetupWindow()`; never over the radio | — | built |
| R4 | An `offline` or relocated compute can only return to provisioning through local administration | **Medium** (operational) | `keymaker-compute reset` / `open-window`, root or `keymaker-admin` only; no button, and the catalogue no longer suggests one | reset through authenticated fleet management, or while offline only in a technician-certificate session (`PROTOCOL.md` §16); never a button or power-cycle pattern | designed with R2 |
| R5 | Device key, record and counter are software files; storage access copies them | **Medium** | the device key may live in a TPM or token: `device.key.uri` holds an OpenSSL store URI (`handle:…` with tpm2-openssl, `pkcs11:…`), loaded without ever prompting, with the key checked against the certificate; a key file remains the demo default | provision computes with a TPM key (`keymaker-compute enroll --key-uri`); record sealed by the TPM; encrypted storage; TPM monotonic counter (`COMPUTE.md` §7.1) | key URIs built; TPM hardware for production |
| R6 | Demo CA private key is public | **Low** (demo only) | intended: in `demo/pki/` and, for lab factory stations, in the separate `keymaker-demo-factory` package (never in `keymaker`, CI checks; RELEASE.md §2.1) | production CA in an HSM | production |
| R7 | Denial of service by jamming, holding the session slot or triggering the lock | **Low** | timeouts, setup window, 1 h lock cap, `retry_after` | jamming cannot be prevented | accepted |
| R8 | Metadata visible: sessions, timing, compute ID, coarse record sizes | **Low** | padding to 256-byte blocks; advertising only during the setup window | optionally omit the device name from advertisements | accepted |
| R9 | Changing site Wi-Fi credentials requires visiting every compute | **Medium** (operational) | re-provision after `reset` | v2: authenticated reconfiguration over the site network; R4 meanwhile | v2 |
| R10 | Revocation does not reach offline computes or configurators automatically | **Low** in v1 | configurator denylist shipped with keymaker | part of R2's design if technician certificates are adopted | with R2 |
| R11 | If the factory keeps setup codes, that list is a single point of compromise | **Low** | Keymaker never stores a code: the factory writes it once into `setup-card.txt` for printing and says to delete the directory | a lost card means re-personalising the compute | policy: never keep codes |
| R12 | Platform assumptions unverified on hardware | **Low** | Just Works with LE Secure Connections, no bond kept, MTU 517 and WPA3-SAE with PMF work on Raspberry Pi 5; Secure Connections Only mode is unusable (R22) | `btmon` evidence of link encryption and the 16-byte key | hardware evidence (`docs/EVIDENCE.md`) |
| R13 | Installed packages are not checked automatically | **Low** | Sigstore build-provenance attestations, `SHA256SUMS` and SBOMs for every package; draft releases reviewed by a maintainer; SHA-pinned actions | a signed apt repository if packages are distributed beyond the lab | built |
| R14 | NetworkManager stores the site password at rest (root-only, plain text) | **Low** alone; its impact is R17 | standard Linux behaviour | encrypted storage (R5, R19) | accepted |
| R15 | SPAKE2+ is not FIPS-approved | **Low** | deliberate trade-off | none | accepted |
| R16 | The setup code printed on the outside of an installed compute is readable by anyone in the room | **Low** | the device label carries only `TETON:1;ID=…;`; the code is on a removable setup card that ships with the compute and leaves with the installer (`PROTOCOL.md` §10); scanning the device label is refused with "scan the setup card"; `factory personalize` writes `device-label.txt` and `setup-card.txt` | — | built |
| R17 | Every compute on a site holds the same site Wi-Fi password, so one compromised compute gives network access | **High** (contained by the requirements) | WPA2/WPA3-Personal only; deployment requirements in `COMPUTE.md` §5.6: Teton devices on their own SSID or VLAN, isolated from clinical systems, per-device passphrases where the Wi-Fi offers them | per-device credentials carried in `set_wifi`: per-device passphrases (today), DPP Connectors where the site's access points run DPP network access (`DESIGN.md` §2.3; needs DPP key management in the compute's Wi-Fi driver), 802.1X EAP-TLS with each compute's own certificate, specified in `PROTOCOL.md` §17 | requirements in force; EAP-TLS designed (`PROTOCOL.md` §17) |
| R18 | Factory partners see device private keys and setup codes during personalisation | **Medium** | `keymaker-compute enroll` makes the key on the compute (file or TPM) and outputs a certificate request; `factory personalize --csr` checks its signature and signs it without ever seeing a key; the station still draws and prints the code (R11) | CA signing as an authenticated, rate-limited, logged service; reconcile issued serials against shipped devices; the older station-generated flow stays for the demo | built |
| R19 | Exposed local interfaces (SD card, USB, serial console, network boot) let brief access copy keys or bypass protections | **High** for production | `keymaker-compute-audit` (in `teton-compute`) reports a key file instead of a TPM key, unencrypted storage, a serial console or login, USB or network boot, unsigned boot, SSH password login, a shared Wi-Fi password, and the demo identity; checklist in `COMPUTE.md` §7.2 | the physical measures themselves: enclosure, OS image with encrypted storage and signed boot | audit built; platform measures for production |
| R20 | Personal or clinical data could creep into names, notes, receipts or logs in future changes | **Low** | none exists; `Receipts.ResultsAndExportsCarryOnlyTechnicalFields` fails if a result field or CSV column is added without review | G13's rule | built (test) |
| R21 | Release trust rests on GitHub: a compromised maintainer account, workflow or action could produce packages that verify as genuine | **Medium** | SHA-pinned actions, Dependabot updates reviewed, draft releases, CodeQL on workflows; the publish job runs in the `release` environment, which waits for a maintainer's approval once required reviewers are set | repository settings: two-factor authentication, branch protection with required CI and review, protected `v*` tags, required reviewers on `release` (`RELEASE.md` §1.3) | workflow gate built; repository settings by the maintainers |
| R22 | The compute cannot refuse LE Legacy Pairing (`SecureConnections = on`, not `only`), so a central that pairs that way gets a link a recording can decrypt | **Low** | keymaker always pairs with Secure Connections; the protocol never relies on the link layer | none: L2 and L3 protect credentials and the code regardless | accepted |
| R23 | A receipt's `received_at` is not signed | **Low** | the compute has no clock, the configurator no key; editing it only moves the certificate validity check | none | accepted |

---

## 12. Assurance: how the model is verified

| Method | What it covers | Where |
|---|---|---|
| Independent reference implementation | a separate Python implementation (own P-256 arithmetic, checked against the RFC 9383 vector) produces the same bytes as the C++ for every derivation and message; the Python hardware client provisions the real C++ agent | `tests/vectors/`, `Vectors.*`, `Spake2Plus.Rfc9383TestVector`, `Compute.PythonConfiguratorOverSim` |
| Attack tests | one test per attack in section 6 | `tests/unit/test_session.cpp`, `test_spake2plus.cpp`, `test_compute*.cpp`, `test_receipts.cpp` |
| End-to-end | full provisioning over sockets at MTU 23, air capture searched for secrets, a fake compute receives only M1; the CLI (wizard, JSON mode, `--loop`, receipts, CSV) and the GUI's driver against the real keymaker and compute agent | `test_e2e.cpp`, `Cli.EndToEnd`, `Gui.Driver`, CI air-capture check |
| Test count | 123 GoogleTest tests, 2 on a private D-Bus, 3 Python end-to-end harnesses (127 ctest entries) | `ctest --preset release` |
| Fuzzing | 9 libFuzzer targets, including two that get past the encryption and fuzz the parsers behind it, and one for receipts | `fuzz/`, CI 60 s per target |
| Sanitizers | AddressSanitizer, UndefinedBehaviorSanitizer, ThreadSanitizer on every test | CMake presets, CI |
| Static analysis | clang-tidy with every enabled check an error; Clang Safe Buffers; CodeQL security-extended on C/C++, Python and workflows | `.clang-tidy`, `cmake/KeymakerSafety.cmake`, `.github/workflows/codeql.yml` |
| Hardening check | stack protector, CET / BTI+PAC landing pads in Keymaker's own code, RELRO, PIE, FORTIFY verified in the binary | `scripts/check-hardening.sh`, CI |
| Release integrity | attestations and checksums for every package; tag must equal the project version | `.github/workflows/release.yml`, `RELEASE.md` §3 |
| Security evidence | automated: no secret in the journal, the D-Bus status or the state file over a whole session. On hardware, by hand with standard tools: `btmon` traces of LE Secure Connections pairing, key size and encryption before any data, an unencrypted write refused, the journal, D-Bus traffic, state files and process arguments searched for every secret, lockout and rollback | `docs/EVIDENCE.md`, `Compute.NoSecretReachesTheJournalTheStatusServiceOrTheStateFile` |
| Review | every change to a control or invariant is checked against this document | section 13 |

**Known gaps in assurance:** a TPM-held key is tested through the same OpenSSL store
path with a `file:` URI, not on a TPM (R5); link-layer controls (§2.5) cannot be tested on the simulated link; their
evidence is the hardware procedure of `docs/EVIDENCE.md`; the security of
OpenSSL, BlueZ and the kernel is assumed (AS5), not tested; nothing checks
that installed packages were verified (R13).

---

## 13. Keeping this model current

* A change to the wire protocol, a control, an invariant (section 8) or a
  secret's life cycle (section 9) updates this document in the same change, and
  `PROTOCOL.md` §15 if the threat summary changes.
* Every new attack test is listed under its goal in section 6.
* When a risk in section 11 is treated, its row moves to the relevant goal as
  a control, or stays as an accepted risk with the reason.
* Re-read the whole model before each release.
* `docs/COMPLIANCE.md` maps this model to GDPR, HIPAA, SOC 2, Cyber
  Essentials and US law; keep the two in step.

---

## 14. Alignment with Teton's device security principles

### The threat model

| Teton's threat model | In Keymaker |
|---|---|
| Brief, opportunistic access in semi-monitored rooms must not be enough to open the device, plug something in, or trigger a mode that bypasses protections | AS1, A9, G15. A provisioned compute has no radio provisioning mode, no button, and reset needs an administrator. The code is not on the device (R16). Gaps: local interfaces (R19, audited), and reopening an installed compute (R4, designed with technician certificates, never a button) |
| More capable attackers with tools and time are possible; trust must come from the architecture | A4 and A2: the certificate plus SPAKE2+ record requirement (G2), per-device secrets (G8), forward secrecy (G6), a memory-hard record (R1). What storage access gives away: `COMPUTE.md` §7.1 |
| The supply chain can be manipulated | A8, A10, AS11, AS12: CI gates, CodeQL, SBOMs, attestations and SHA-pinned actions today (G12); keys generated on the device (R18) and a release approval gate (R21) built; the maintainers' GitHub settings (R21) and an authenticated CA signing service open |
| Fleet effects: one compromised unit must not grant access to other devices, data or the wider system | G8: no fleet-wide secret on any device; the salt includes the device ID. Gap: the shared site Wi-Fi password (R17) |
| Privacy: devices must not hold identifying or clinical information, even if fully compromised | G13: Keymaker handles none; Bluetooth is off once provisioned; rule for later stages (R20) |

### The principles

| Principle | How Keymaker meets it | Open items |
|---|---|---|
| **Minimise what the device knows** | The compute stores a SPAKE2+ record, not the setup code; no personal or clinical data anywhere in the protocol, receipts or CSV; Bluetooth off after provisioning | R17 (contained by the deployment requirements; 802.1X EAP-TLS designed, `PROTOCOL.md` §17) |
| **Assume physical access is possible** | Persistent lockout survives power cycles and `reset`; setup window only while unprovisioned; no radio provisioning once provisioned; no button; the attempt counter is fail-closed | R19 (platform), R4 (designed), R5 (TPM hardware) |
| **Each device as its own trust boundary** | Per-device key, certificate, code and record; a CA leak alone yields no credentials; the compute authenticates every session from scratch | R17 (the shared site password) |
| **Integrate safely** | No cloud, no inbound service, nothing running on the site network during provisioning; the compute keeps a network only once the technician confirmed it (G16); IT chooses the credentials; signed receipts and the CSV export let IT audit what joined; the compute application integrates through a read-only status interface | an IT-facing one-page summary (network requirements: `COMPUTE.md` §5.6; files and privileges: §7, §9) |
| **Prefer transparency over obscurity** | Public specification and threat model; standard algorithms (RFC 9383, scrypt RFC 7914, AES-GCM, ECDSA P-256); an independent reference implementation; demo keys public; attested builds from a public workflow; nothing relies on being hidden | — (disclosure route in `SECURITY.md`) |

---

## 15. An attacker's view

The cryptography is the hard part to break. The realistic ways in go around
it: through the setup card, the compute's storage, people, the factory and
the software underneath. Easiest first, for the current design:

| # | Attack | Attacker needs | What they get | Effort | Status |
|---|---|---|---|---|---|
| 1 | Pull an exposed SD card and read it | a minute of physical access (A9 → A4) | the site Wi-Fi password, so they can join the site network (R14, R17); the device key, to impersonate that compute (R5); the SPAKE2+ record, brute-forced to the code in about a GPU-month (R1) | Low | open for production (R19, audited by `keymaker-compute-audit`); the most damaging cheap attack |
| 2 | Get hold of a setup card | access to the compute's box before installation, or a card the installer kept | provision that compute onto their own network during its setup window, or deny service | Low | the code is not on the installed compute (R16, built); any card holder may provision (R2, technician certificates designed) |
| 3 | Compromised technician laptop (malware, a fake `keymaker`) | code running on the laptop while it is in use | every Wi-Fi password the technician types | Medium | assumed away (AS2); attested releases (G12) against a fake binary; per-device credentials (R17) limit what leaks |
| 4 | Former or rogue technician | setup cards they kept | provision those computes; no per-person revocation | Low | R2, R10 (designed) |
| 5 | Factory insider | access to the personalisation station | the setup codes while cards are printed; in the station-generated demo flow, device keys too | Medium | keys made on the compute (R18, built); codes never kept (R11, policy) |
| 6 | Bug in BlueZ, the kernel's Bluetooth stack or OpenSSL | radio range while the compute advertises | possibly code execution before any authentication | High (needs an unknown vulnerability) | assumed (AS5); Bluetooth runs only during the 15-minute setup window of an unprovisioned compute (R3); keep packages patched |
| 7 | A production compute shipped with the demo identity or demo CA | a release or factory mistake | anyone can make "genuine" certificates; with attack 1 they can fully impersonate a compute | Mistake | `keymaker` never carries a CA key (CI check); `keymaker-compute-audit` reports the demo identity; a production `teton-compute` must not ship it (R6) |
| 8 | Weak randomness on the compute | a platform fault | predictable keys and IVs | Unlikely | assumed (AS4); OpenSSL seeds from the kernel's `getrandom`, which waits until the kernel pool is ready |
| 9 | Evil twin access point after provisioning | the site Wi-Fi password (from attack 1 or an insider) | an access point the compute joins, to watch or alter its traffic | Medium | outside Keymaker; per-device credentials (R17) and authenticated, encrypted application traffic |
| 10 | Denial of service | radio range | jamming, holding the single session slot, triggering the lock (up to 1 hour) | Low | accepted (R7); bounded by the setup window |

**Attacks that do not work.**

| Attack | Why it fails |
|---|---|
| Record the radio, crack it later | two layers of encryption with fresh keys every session; nothing in a recording lets anyone test a code guess (G5, G6) |
| Guess the code over the air | one guess per connection, then a persistent lockout from 30 s doubling to 1 hour: at most about 8,760 guesses a year out of 10^10 codes, and only while a setup window is open |
| Man in the middle | the certificate check, the transcript signature and the SPAKE2+ confirmations all fail; at most the attacker cuts the connection (G2) |
| Fake compute to collect passwords | needs a Teton-signed key and that compute's record; a CA leak or a card alone is not enough |
| Replay, tamper with or reorder records | counters, transcript-bound keys and authentication tags (G4) |
| Timing attacks on the key exchange | constant-time point multiplication and secret-safe big numbers in OpenSSL |
| Forge a receipt | needs the device's private key (G7), unless attack 1 or 5 happened |
| Downgrade Bluetooth to legacy pairing | `keymaker` always pairs with Secure Connections; a legacy link still shows only Keymaker's ciphertext (R22) |

**The pattern.** Every attack that works reaches a secret kept somewhere
reachable (the storage, a card, the laptop), a person who is not individually
identified, or the platform underneath. None breaks the protocol. The fixes
that buy the most, in order:

1. **R19 + R5, close the storage:** an enclosure over the card and ports, the
   key in a TPM, encrypted storage. This stops attack 1.
2. **R17, per-device site credentials:** then even attack 1 or 3 does not
   open the whole site network.
3. **R2 + R10, technician authorisation:** stops attacks 2 and 4.
4. **Release discipline (R6, R21):** no demo identity in production, protected
   release settings.

This analysis is the project's own. Before production, the protocol and the
compute agent should have an external review or penetration test.

---

## 16. Fixing for production: what freezes at manufacture

Most open items can be fixed later by a software update. Some are frozen into
every compute when it leaves the factory, and no update reaches back into a
device that has shipped; those must be decided before the first production
batch.

| Kind | Examples | Fixable after units ship? |
|---|---|---|
| **A. Frozen at manufacture** | the TPM, the enclosure, what is printed on the card, where the key is made, how the record is derived | no: only new batches get the fix, or units are recalled and re-personalised |
| **B. Protocol** | technician certificates, new credential types | yes, through versioning; unprovisioned stock runs whatever software it shipped with until it is provisioned and updated |
| **C. Software and operations** | the compute agent, the configurator, deployment rules | yes, at any time, given a trustworthy update channel |

| Risk | Production fix | Kind | After shipping? |
|---|---|---|---|
| R1 record brute-forceable | scrypt and 10-digit codes (built); delete the record once provisioned (§17); a high-entropy secret on the card for new batches (§17) | C (deletion), A + B (secret) | deletion: yes, by update. Secret: no, the record is derived at the factory from a code the device never stores, so shipped units keep theirs. **Decide the secret before production** |
| R16 code readable on the device | the code on a removable card (built) | A | the physical card. **Decided** |
| R18 the factory sees keys | key made on the compute (built; TPM for production) | A | shipped keys stay as they are. **Decide the TPM before production** |
| R5 / R19 key copyable; exposed interfaces | TPM, encrypted storage, signed boot, enclosure, console and USB / network boot disabled | A (hardware) + C (settings) | hardware no; boot settings and encryption partly by update. **Decide the hardware before production** |
| R11 the factory keeps codes | never keep them (policy) | Operations | a list that was never kept cannot be created later. **Decided** |
| R2 / R10 any card holder may provision | technician certificates (`PROTOCOL.md` §16) | B + C | yes, by update; units shipped before it accept code-only provisioning until first provisioned and updated |
| R3 sessions while unprovisioned | 15-minute setup window (built) | C | yes |
| R4 returning to provisioning | reset through fleet management, or in a technician-certificate session | C | yes |
| R17 shared site password | isolated SSID or VLAN and per-device passphrases (today); DPP Connectors or 802.1X later | Operations + B + C | yes: new credential types by update, sites switch by re-provisioning |
| R9 a password change needs a visit | authenticated reconfiguration over the site network | C | yes (v2) |
| R13 / R21 the update channel | attested releases (built); a signed apt repository and protected release settings | C | yes, but every other software fix travels through it, so it must exist **before production** |
| R6 demo identity | a production `teton-compute` without the demo identity; production CA in an HSM | A + C | units shipped with the demo identity must be re-personalised. **Decide before production** |

---

## 17. Removing brute force of the setup code

Two different attacks need different answers. The root cause of both is that
10 digits are only about 33 bits: a slower key derivation buys time and does
not remove the problem.

**Online guessing, over the air: closed in practice.** One guess per
connection, a persistent lockout that survives restarts and `reset`, and the
setup window (R3) limit an attacker to at most about 8,760 guesses a year at
the one-hour lock, out of 10^10 codes, and only while a window is open.
Technician certificates (R2, designed) would make even a correct guess
insufficient.

**Offline brute force of a stolen record: the remaining gap (R1).** It needs
a copy of the compute's storage, and costs about a GPU-month per compute
today. Four measures, of which only the last is built:

| # | Measure | Effect | Limits and cost | When | Status |
|---|---|---|---|---|---|
| 1 | Delete the SPAKE2+ record once provisioning is committed | an installed compute has no record to brute-force, and its setup card no longer works | re-provisioning can no longer use the card: `reset` keeps the record today (`PROTOCOL.md` §9), so it needs a replacement path first (R4). Delete only after the technician's `finish`, never while a rollback is possible. Deleting a file on flash does not reliably erase it, so it needs encrypted storage (R19) to hold against a pulled SD card | compute software; reaches shipped units by update | designed |
| 2 | A high-entropy secret on the card (128 bits in the QR code), **replacing** the 10-digit code | brute force is infeasible in every state, including stock in a warehouse, whatever the key derivation; SPAKE2+ is unchanged, only its input | a scanner, or typing the same secret in full (26 base32 characters for 128 bits, 20 for 100). A short code kept as a fallback would need its own record, and that record would bring R1 back | card, factory and protocol (`PROTOCOL.md` §10): before production | designed |
| 3 | Seal the record to the compute's TPM and measured boot | a pulled SD card is useless elsewhere | TPM hardware; root on the running compute still sees the record, because SPAKE2+ needs w0 in clear | hardware: before production | for production (R5) |
| 4 | Memory-hard derivation and a longer code | slows guessing, does not remove it: scrypt with 128 MiB per guess and 10 digits | none further | — | built |

**Recommended for production: 1, 2 and 3.** Measure 2 does the most: with it
there is nothing to guess in any state, and measure 4 no longer matters.
Measures 1 and 3 then protect against what a stolen record allows without
guessing anything: together with the stolen device key, playing that
compute's side of the handshake to a technician.

| State of the compute | What protects the setup secret |
|---|---|
| In the box or warehouse | 2: nothing to guess; 3: the record is sealed |
| Installed and provisioned | 1: the record is gone |
| SD card pulled | 3: unreadable on other hardware |
| Over the air, at any time | SPAKE2+, the lockout and the setup window (built) |

None of these protects the other secrets in the storage: the site Wi-Fi
password (R14, R17) and the device key (R5) need encrypted storage and a TPM.

**Other guessable secrets.** Site-profile passphrases, if site profiles are
adopted, can be guessed offline from a stolen file: generate them (six random
Diceware words are about 77 bits) instead of letting people choose, or encrypt
profiles to technicians' keys once technician certificates exist. A site's
WPA2 password can be guessed from a captured handshake, outside Keymaker:
sites should prefer WPA3, which Keymaker supports, and per-device credentials.
