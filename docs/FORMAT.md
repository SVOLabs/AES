# .sov container (v1), little-endian

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | magic `SOV1` |
| 4 | 1 | version = 1 |
| 5 | 1 | kind: 1 nfc, 2 rfid, 3 ir, 4 picopass (0 = internal index) |
| 6 | 2 | reserved |
| 8 | 16 | IV, random per file |
| 24 | 4 | ciphertext length |
| 28 | n | AES-256-GCM ciphertext |
| 28+n | 16 | GCM tag over header (AAD) + ciphertext |

Plaintext: `u16 name_len | name | u8 ext_len | ext | u32 data_len | data | zero padding`,
padded to a multiple of 256 bytes.

## Key files
`aes.key` = `salt(16) | iv(16) | wrapped_key(32) | tag(16)`.
Wrap key = enclave_encrypt(PBKDF2-HMAC-SHA256(pin, salt, 20000)). Without the device's enclave key
the PIN cannot be tested offline.

`aes.idx` is a `.sov` container whose payload is lines of `id|kind|ext|timestamp|name`.
