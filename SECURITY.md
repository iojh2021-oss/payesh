# Security policy

## Reporting a vulnerability
Please do **not** open a public issue for security problems. Use GitHub's private reporting:
**Security → Report a vulnerability** on this repository. Include the affected version (shown in the app / release name),
steps to reproduce and, if you can, a proof of concept. I aim to answer within 7 days and to fix confirmed issues within 30 days.

## What is in scope
- The Android app (`app/`): VPN packet handling, DNS sinkhole, the Rust analysis engine, update and database verification.
- The build and release pipeline (`.github/workflows/`) and the signing scheme of the AV database and app updates.

## Trust model (short)
- The app update and the threat database are published from this repository. Both are checked on the phone:
  SHA-256, an ECDSA signature for the database, and an ML-DSA-65 signature once the phone has seen a valid one (it then refuses unsigned data).
- The fixed APK signing key (`KEYSTORE_BASE64`) and the signing keys (`AV_SIGN_KEY`, `AV_MLDSA_KEY`) are GitHub secrets. Whoever can change
  the workflows or read the secrets can publish an update: protect the account (2FA, branch protection, review of workflow changes).
- A VirusTotal API key is typed into the app and sealed in the Android Keystore. It is never built into the public APK.

## Known limits
The app runs without root. It cannot see the kernel, block an install before it happens, or stop an app that resolves DNS itself or uses fixed IPs.
It is not a replacement for a commercial endpoint-protection product.

## Firewall and quarantine (manual)
- A blocked app gets no socket from the VPN. This is enforced in user space inside the Payesh VPN: it does not hold if the VPN is not running
  (use Android's Always-on + "Block connections without VPN"), if another VPN replaces it, or against apps with root/system privileges.
- ICMP cannot be attributed to an app; it is dropped for everyone while a rule exists (switchable).
- Quarantined files: AES-256-GCM, per-item random key wrapped by an Android Keystore key, 64 KiB authenticated chunks (reordering, truncation and
  appending are detected). Paths are validated when a container is written and again when it is read.
- Sealed export (`.pqv`): hybrid ML-KEM-768 + X25519 (key = SHA3-256 over both secrets, both ciphertexts and both public keys), AES-256-GCM.
  The ML-KEM code is Bouncy Castle's; no external audit of this construction has been done.
