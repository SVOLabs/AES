<div align="center">
<pre>
,adPPYba,   ,adPPYba,   8b       d8
I8[    ""  a8"     "8a  `8b     d8'
 `"Y8ba,   8b       d8   `8b   d8'
aa    ]8I  "8a,   ,a8"    `8b,d8'
`"YbbdP"'   `"YbbdP"'       "8"
</pre>
</div>

<p align="center">
  <a href="https://github.com/azimuthinc/sov/actions/workflows/build.yml">
    <img src="https://github.com/azimuthinc/sov/actions/workflows/build.yml/badge.svg" alt="Build">
  </a>
  <img src="https://img.shields.io/badge/ISO%20Version%20-1.5.1-blue?logo=" alt="ISO Version : 1.5.1">
  <img src="https://img.shields.io/badge/Claude-D97757?logo=claude&logoColor=fff" alt="Claude">
  <img src="https://custom-icon-badges.demolab.com/badge/ChatGPT-74aa9c?logo=openai&logoColor=white" alt="ChatGPT">
  <a href="https://github.com/azimuthalLLC/sov/releases/tag/AzimuthDEV">
    <img src="https://img.shields.io/badge/Releases-Version%3A%200.1-brightgreen?logo=Github" alt="Releases: Version: 0.1">
  </a>
</p>


**sov (Sercure Object Variable)** is an Format for the **Flipper Zero** that encrypts `.nfc | .rfid | .ir | .picopass` files using AES-256-GCM and a session key that is stored in RAM

This protects you from a person having your Micro-SD card and reading the RAW data of it. Because the Flipper Zero isnt encrypted all the data is readable. `.sov` Protects your important files `.nfc | .rfid | .ir | .picopass` from being copied and read.

On a PC if a user tries to open the `.sov` it will look like this in notepad:

<div align="center">
<pre>
SOV1

00 00 00 00 00
00 00 00 00 00
00 00 00 00 00
</pre>
</div>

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
