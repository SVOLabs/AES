# Security

**Unaudited hobby software. Do not rely on it for anything you cannot afford to lose or leak.**

## Protects against
- Someone reading the SD card on a PC (names, types, contents hidden; only file count and
  approximate size classes leak).
- Tampering: every file and the index are AES-GCM authenticated.

## Does NOT protect against
- A stolen Flipper plus a weak PIN. Attempts must run on the device (the key is bound to its
  enclave key) but nothing stops an attacker trying PINs slowly. Use a long PIN/passphrase.
- Resetting the fail counter by restoring an SD image. Counters kept on the SD card are not a hard limit.
- Old flash blocks surviving deletion (wear-leveling). "Secure delete" is best-effort.
- Plaintext you choose to Export, or plaintext originals you chose not to delete.
- A compromised firmware, or someone watching you type the PIN (the PIN field is not masked).

## Reporting
Open a private GitHub security advisory on this repository.
