# Security policy

Keymaker provisions Wi-Fi credentials to devices in care settings, so
security reports are welcome and taken seriously. This file says how to
report a vulnerability, what is in scope, and what to expect.

> **Keymaker is a demo.** Its CA private key is public (`demo/pki/`) and the
> `teton-compute` package installs one shared demo identity. Do not deploy it
> to real devices as is (`docs/SECURITY_MODEL.md` §11 lists what production
> adds).

## Reporting a vulnerability

**Please report privately**, not in a public issue, pull request or
discussion:

1. Open the repository on GitHub, go to **Security → Report a
   vulnerability** (GitHub private vulnerability reporting).
2. Describe the problem, the affected version or commit, and how to
   reproduce it. A proof of concept, a `btmon` trace or the exact input helps.
3. Say whether and how you would like to be credited.

Do not include real Wi-Fi passwords, real setup codes or personal data in a
report; the demo values (`Wing4-Clinical!`, `48213-90756`) are fine.

## What to expect

* An acknowledgement within **7 days**.
* An assessment (accepted, needs more information, or not a vulnerability,
  with the reason) within **30 days**.
* For an accepted report: a fix in a new release, a GitHub security advisory
  describing the issue and its severity, and credit if you want it. We aim to
  publish within **90 days** of the report, sooner for serious issues, and
  will agree a date with you if a fix needs longer.

These are targets for a small project, not contractual commitments.

## Supported versions

Only the **latest release** receives security fixes. Releases are `vX.Y.Z`
tags with attested packages; check a download before installing
(`docs/RELEASE.md` §3):

```bash
sha256sum --ignore-missing -c SHA256SUMS
gh attestation verify <file> --repo <owner>/Keymaker
```

## Scope

**In scope:** the provisioning protocol and its implementation (`core/`,
`link/`), the compute agent (`compute/`), the configurator and GUI (`cli/`,
`gui/`), the packages and their configuration (`packaging/`), the build and
release workflows (`.github/`). For example:

* recovering a Wi-Fi password or setup code from the air, a receipt, a log,
  D-Bus, a state file or a process's arguments;
* provisioning a compute without its setup code, or making the configurator
  send credentials to a compute that is not the one on the card;
* bypassing the attempt counter, the lockout or the setup window;
* forging or altering a receipt so that `verify-receipts` accepts it;
* memory-safety bugs, crashes or hangs from input a remote peer controls;
* privilege escalation through the compute agent, its D-Bus interface or
  its package;
* a way to make the release workflow attest a package it did not build from
  the tagged commit.

**Out of scope** (known and documented, not vulnerabilities):

* anything that depends on the public demo CA key or the shared demo
  identity (`demo/pki/README.md`);
* the risks recorded as accepted or designed-only in
  `docs/SECURITY_MODEL.md` §11, for example: the compute cannot refuse LE
  Legacy Pairing (R22), every compute on a WPA-Personal network holds the
  same password (R17), a setup-card holder can provision that compute (R2),
  software keys and unencrypted storage on the demo platform (R5, R19);
* denial of service by radio jamming or by holding the single session slot
  (R7);
* attacks that need root on the compute or on the technician's laptop while
  it is in use;
* vulnerabilities in OpenSSL, BlueZ, NetworkManager, GLib or the operating
  system itself (please report those upstream; tell us if Keymaker's use of
  them makes things worse).

## Safe harbour

Good-faith research on your own devices and test setups, within this scope,
is welcome. Do not test against devices or networks you do not own or have
permission to use, do not access or keep data that is not yours, and give us
a reasonable chance to fix an issue before you disclose it.

## How Keymaker is built to be checked

The protocol is public (`docs/PROTOCOL.md`), with an independent Python
reference implementation and test vectors (`tests/vectors/`). The threat
model, security goals and the tests that prove them are in
`docs/SECURITY_MODEL.md`; the evidence procedure for real hardware is in
`docs/EVIDENCE.md`. Every change runs sanitizers, fuzzing, clang-tidy and
CodeQL.
