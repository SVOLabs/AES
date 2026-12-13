# SOV (secure object variable): encrypted card storage for Flipper Zero

SOV encrypts your saved `.nfc`, `.rfid`, `.ir` and `.picopass` files into opaque `.sov`
containers (AES-256-GCM). The app shows up on the Flipper as **AES**. Pull the SD card and plug it into a PC: you see random-named
blobs, no card names, no readable data.

> **Status: early / unaudited / not yet compiled against every firmware.** Read [SECURITY.md](SECURITY.md).

## How it works
1. First run: choose a PIN. A random 256-bit session key is generated and stored wrapped
   (PIN -> PBKDF2 -> Flipper device-unique enclave key -> AES-GCM) in `aes.key`.
2. **Encrypt a file**: pick a file on the SD card; SOV seals it as `<random>.sov` and offers
   to delete the plaintext original. Real names live only in an encrypted index (`aes.idx`).
3. **Files**: browse by real name; rename or delete. Export writes plaintext back to the SD
   card and always asks first.
4. The session key exists only in RAM, and auto-locks after idle.

Data lives in `/ext/apps_data/sov/`. Format: [docs/FORMAT.md](docs/FORMAT.md).

## Build
```
pip install ufbt
ufbt            # builds dist/sov.fap
ufbt launch     # builds + runs on a connected Flipper
```
Crypto calls marked `[HAL]` in `lib/sov_crypto.c` may need small edits for your firmware
(official / Momentum / Unleashed).

## Not done yet
Card emulation hook, live card capture, host-side tests, PIN masking, shutdown-time zeroize.
