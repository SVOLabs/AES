# AES (Sercure Object Variable)

> [!NOTE]
> If wanted, back-up data onto a pc with your `.nfc | .ir | .rfid | .picopass` files.

AES (Sercure Object Variable) encrypts `.nfc | .ir | .rfid | .picopass` files on a **Flipper Zero**. The files that were encrypted are made into `.sov` files encrypted with AES-256-GCM which is very secure.

On a PC if someone tries to read an **`.soc`** file itll say **SOV1** and random binary data below it. It'll practically be impossible to obtain the original name and data of the card and stuff without the decryption.

> [!CAUTION]
> Encryption has **NOT** been tested by our QA Tester. Please use with caution. DATA corrupted or permanently encrypted is not on us. You have been warned by ***SVOLabs***

-

# How It Works

**First run**: choose a PIN. A random 256-bit session key is generated and stored wrapped (PIN -> PBKDF2 -> Flipper device-unique enclave key -> AES-GCM) in aes.key.

**Encrypt a file**: pick a file on the SD card; SOV seals it as `<random>.sov` and offers to delete the plaintext original. Real names live only in an encrypted index `(aes.idx)`.

**Files**: browse by real name; rename or delete. Export writes plaintext back to the SD card and always asks first.

The session key exists only in RAM, and auto-locks after idle.

Data lives in `/ext/apps_data/sov/`. Format: [docs/FORMAT.md](docs/FORMAT.md).

## Build
```
pip install ufbt
ufbt            # builds dist/sov.fap
ufbt launch     # builds + runs on a connected Flipper
```
Crypto calls marked `[HAL]` in `lib/sov_crypto.c` may need small edits for your firmware.
