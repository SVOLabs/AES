"""Independent check: decrypt a C-produced .sov with Python's AES-GCM, per docs/FORMAT.md."""
import sys, struct
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
blob = open(sys.argv[1], 'rb').read()
key = bytes((i * 7 + 1) & 0xFF for i in range(32)); cid = b"0123456789abcdef"
assert blob[:4] == b"SOV1" and blob[4] == 2 and blob[5] == 0
iv = blob[8:20]; ct_len = struct.unpack_from("<I", blob, 24)[0]
assert len(blob) == 28 + ct_len + 16
pt = AESGCM(key).decrypt(iv, blob[28:], blob[:28] + cid)   # ciphertext||tag, AAD=hdr||id
nl = struct.unpack_from("<H", pt, 0)[0]; name = pt[2:2+nl]; el = pt[2+nl]
ext = pt[3+nl:3+nl+el]; dl = struct.unpack_from("<I", pt, 3+nl+el)[0]
data = pt[7+nl+el:7+nl+el+dl]
print("python cross-check:", name, ext, data[:28]); assert name == b"office_door" and ext == b".nfc"
print("  ok   independent AES-GCM implementation decrypts the container (format matches FORMAT.md)")
