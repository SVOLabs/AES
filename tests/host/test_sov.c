#include "../../core/sov_format.h"
#include "../../core/sov_kdf.h"
#include "stubs/furi_hal_crypto.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
extern uint8_t mock_device_key[32];
static int fails;
#define CHECK(c, msg) do { if(c) printf("  ok   %s\n", msg); else { printf("  FAIL %s\n", msg); fails++; } } while(0)

int main(int argc, char** argv) {
    uint8_t key[32]; for(int i = 0; i < 32; i++) key[i] = i * 7 + 1;
    const char* id = "0123456789abcdef";
    SovObject o; memset(&o, 0, sizeof(o));
    strcpy(o.name, "office_door"); strcpy(o.ext, ".nfc");
    const char* txt = "Filetype: Flipper NFC device\nVersion: 4\nUID: 04 11 22 33\n";
    o.data = (uint8_t*)txt; o.data_len = strlen(txt);

    printf("container:\n");
    uint8_t* blob; size_t n;
    CHECK(sov_seal(key, id, &o, &blob, &n), "seal");
    CHECK(n % 256 == 28 + 16, "size = header + padded(256) + tag");
    CHECK(blob[5] == 0, "header kind byte is 0 (type not leaked)");
    CHECK(!memmem(blob, n, "office_door", 11) && !memmem(blob, n, "Flipper", 7), "no plaintext in file");
    if(argc > 1) { FILE* f = fopen(argv[1], "wb"); fwrite(blob, 1, n, f); fclose(f); }

    SovObject r;
    CHECK(sov_open(key, id, blob, n, &r), "open round-trip");
    CHECK(!strcmp(r.name, "office_door") && !strcmp(r.ext, ".nfc") && r.kind == SovKindNfc, "name/ext/kind restored");
    CHECK(r.data_len == o.data_len && !memcmp(r.data, txt, r.data_len), "data restored");
    sov_object_wipe_free(&r);

    uint8_t k2[32]; memcpy(k2, key, 32); k2[0] ^= 1;
    CHECK(!sov_open(k2, id, blob, n, &r), "wrong key rejected");
    CHECK(!sov_open(key, "fedcba9876543210", blob, n, &r), "swapped/renamed id rejected (AAD bind)");
    CHECK(!sov_open(key, id, blob, n - 1, &r), "truncated rejected");
    int bad = 0;
    for(size_t i = 0; i < n; i++) { blob[i] ^= 0x01; if(sov_open(key, id, blob, n, &r)) { bad++; sov_object_wipe_free(&r); } blob[i] ^= 0x01; }
    CHECK(bad == 0, "flipping ANY single bit anywhere is rejected");
    free(blob);

    printf("limits:\n");
    SovObject big; memset(&big, 0, sizeof(big)); strcpy(big.name, "x"); strcpy(big.ext, ".ir");
    big.data = calloc(1, 32768); big.data_len = 32768;
    CHECK(sov_seal(key, id, &big, &blob, &n) && sov_open(key, id, blob, n, &r) && r.kind == SovKindIr && r.data_len == 32768, "32 KB object round-trips");
    sov_object_wipe_free(&r); free(blob); free(big.data);
    SovObject emp; memset(&emp, 0, sizeof(emp)); strcpy(emp.name, "e"); strcpy(emp.ext, ".rfid");
    CHECK(sov_seal(key, id, &emp, &blob, &n) && sov_open(key, id, blob, n, &r) && r.data_len == 0, "empty data round-trips");
    sov_object_wipe_free(&r); free(blob);

    printf("key file:\n");
    uint8_t kf[SOV_KEYFILE_LEN]; size_t kn; uint8_t out[32];
    CHECK(sov_wrap_session_key("correct horse", key, kf, &kn) && kn == SOV_KEYFILE_LEN, "wrap (85 bytes)");
    CHECK(sov_unwrap_session_key("correct horse", kf, kn, out) && !memcmp(out, key, 32), "unwrap with right PIN");
    CHECK(!sov_unwrap_session_key("wrong pin", kf, kn, out), "wrong PIN rejected");
    uint8_t t[SOV_KEYFILE_LEN];
    memcpy(t, kf, kn); t[1] ^= 1;  CHECK(!sov_unwrap_session_key("correct horse", t, kn, out), "iteration-count tamper rejected");
    memcpy(t, kf, kn); t[10] ^= 1; CHECK(!sov_unwrap_session_key("correct horse", t, kn, out), "salt tamper rejected");
    memcpy(t, kf, kn); t[40] ^= 1; CHECK(!sov_unwrap_session_key("correct horse", t, kn, out), "wrapped-key tamper rejected");
    mock_device_key[0] ^= 0xFF;
    CHECK(!sov_unwrap_session_key("correct horse", kf, kn, out), "different Flipper (other enclave key) cannot unwrap");
    mock_device_key[0] ^= 0xFF;
    CHECK(sov_unwrap_session_key("correct horse", kf, kn, out), "same Flipper unwraps again");

    printf("legacy v1 migration (read-only):\n");
    {   /* container exactly as the old build wrote it: kind byte plaintext, AAD = 28-byte header only */
        const char* nm = "old_card"; const char* ex = ".rfid"; const char* dat = "Key type: EM4100\nData: 12 34 56 78 9A\n";
        uint8_t pt[256] = {0}; size_t nl = strlen(nm), el = strlen(ex), dl = strlen(dat), o2 = 0;
        pt[o2++] = nl; pt[o2++] = 0; memcpy(pt + o2, nm, nl); o2 += nl; pt[o2++] = el; memcpy(pt + o2, ex, el); o2 += el;
        pt[o2++] = dl; pt[o2++] = 0; pt[o2++] = 0; pt[o2++] = 0; memcpy(pt + o2, dat, dl);
        uint8_t lg[28 + 256 + 16] = {0};
        memcpy(lg, "SOV1", 4); lg[4] = 1; lg[5] = 2; for(int i = 0; i < 12; i++) lg[8 + i] = 0x40 + i; lg[24] = 0; lg[25] = 1;
        uint8_t tg[16];
        furi_hal_crypto_gcm_encrypt_and_tag(key, lg + 8, lg, 28, pt, lg + 28, 256, tg);
        memcpy(lg + 28 + 256, tg, 16);
        SovObject lo;
        CHECK(sov_open(key, "anything-at-all-0", lg, sizeof(lg), &lo), "v1 container opens (AAD = header only)");
        CHECK(!strcmp(lo.name, "old_card") && !strcmp(lo.ext, ".rfid") && lo.kind == SovKindRfid && lo.data_len == dl, "v1 contents + kind restored");
        sov_object_wipe_free(&lo);
        lg[40] ^= 1; CHECK(!sov_open(key, "anything-at-all-0", lg, sizeof(lg), &lo), "v1 tamper rejected"); lg[40] ^= 1;

        /* legacy 80-byte key file: salt|iv|wrapped|tag, 20000 iters, AAD = salt */
        uint8_t lk[80], stretched[32], wk[32];
        for(int i = 0; i < 32; i++) lk[i] = 0x90 + i;
        sov_pbkdf2_sha256((const uint8_t*)"oldpin12", 8, lk, 16, 20000, stretched, 32);
        furi_hal_crypto_enclave_load_key(1, lk);
        furi_hal_crypto_encrypt(stretched, wk, 32);
        furi_hal_crypto_enclave_unload_key(1);
        furi_hal_crypto_gcm_encrypt_and_tag(wk, lk + 16, lk, 16, key, lk + 32, 32, lk + 64);
        uint8_t got[32];
        CHECK(sov_unwrap_session_key("oldpin12", lk, 80, got) && !memcmp(got, key, 32), "legacy 80-byte aes.key unwraps");
        CHECK(!sov_unwrap_session_key("badpin12", lk, 80, got), "legacy key: wrong PIN rejected");
    }

    printf("\n%s (%d failure%s)\n", fails ? "FAILED" : "ALL PASSED", fails, fails == 1 ? "" : "s");
    return fails != 0;
}
