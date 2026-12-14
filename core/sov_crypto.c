/*
 * SOV crypto core.
 *
 * Only the [HAL] spots touch Flipper-specific crypto APIs; they use the signatures that
 * compiled in your CI build (GCM takes the key as its first argument; enclave_unload_key takes
 * the slot). Everything else is plain C and is exercised by tests/host with a mock HAL.
 * PBKDF2/HMAC/SHA-256 are bundled (sov_kdf.c), so no mbedtls dependency is needed.
 */
#include "sov_format.h"
#include "sov_kdf.h"
#include <stdlib.h>
#include <string.h>
#include <furi.h>
#include <furi_hal_crypto.h>
#include <furi_hal_random.h>

#define ENCLAVE_SLOT FURI_HAL_CRYPTO_ENCLAVE_UNIQUE_KEY_SLOT

void sov_secure_zero(void* p, size_t n) {
    volatile uint8_t* v = (volatile uint8_t*)p;
    while(n--) *v++ = 0;
    __asm volatile("" ::: "memory");
}

bool sov_ct_equal(const void* a, const void* b, size_t n) {
    const uint8_t* x = a;
    const uint8_t* y = b;
    uint8_t d = 0;
    for(size_t i = 0; i < n; i++) d |= x[i] ^ y[i];
    return d == 0;
}

bool sov_kind_from_ext(const char* ext, SovKind* k) {
    if(!strcmp(ext, ".nfc")) *k = SovKindNfc;
    else if(!strcmp(ext, ".rfid")) *k = SovKindRfid;
    else if(!strcmp(ext, ".ir")) *k = SovKindIr;
    else if(!strcmp(ext, ".picopass")) *k = SovKindPicopass;
    else return false;
    return true;
}

/* [HAL] AES-256-GCM seal (key passed directly). */
static bool aead_seal(
    const uint8_t* key, const uint8_t* iv, const uint8_t* aad, size_t aad_len,
    const uint8_t* in, uint8_t* out, size_t len, uint8_t* tag) {
    return furi_hal_crypto_gcm_encrypt_and_tag(key, iv, aad, aad_len, in, out, len, tag) ==
           FuriHalCryptoGCMStateOk;
}

/* [HAL] AES-256-GCM open; plaintext is zeroed if the tag does not verify. */
static bool aead_open(
    const uint8_t* key, const uint8_t* iv, const uint8_t* aad, size_t aad_len,
    const uint8_t* in, uint8_t* out, size_t len, const uint8_t* tag) {
    bool ok = furi_hal_crypto_gcm_decrypt_and_verify(key, iv, aad, aad_len, in, out, len, tag) ==
              FuriHalCryptoGCMStateOk;
    if(!ok) sov_secure_zero(out, len);
    return ok;
}

static void put32(uint8_t* p, uint32_t v) {
    p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24;
}

static uint32_t get32(const uint8_t* p) {
    return p[0] | (p[1] << 8) | (p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* AAD = 28-byte header || 16-byte container id */
static void build_aad(uint8_t aad[SOV_HDR_LEN + SOV_ID_LEN], const uint8_t* hdr, const char* id) {
    memcpy(aad, hdr, SOV_HDR_LEN);
    memcpy(aad + SOV_HDR_LEN, id, SOV_ID_LEN);
}

bool sov_seal(
    const uint8_t key[SOV_KEY_LEN], const char* id, const SovObject* o,
    uint8_t** out, size_t* out_len) {
    if(!key || !id || !o || !out || !out_len || (!o->data && o->data_len != 0)) return false;
    if(strlen(id) < SOV_ID_LEN) return false;

    *out = NULL;
    *out_len = 0;

    size_t nl = strnlen(o->name, sizeof(o->name));
    size_t el = strnlen(o->ext, sizeof(o->ext));
    if(nl >= sizeof(o->name) || el >= sizeof(o->ext)) return false;   // not terminated
    if(nl > UINT16_MAX || el > UINT8_MAX || o->data_len > UINT32_MAX) return false;
    if(nl > SIZE_MAX - el - o->data_len - 7) return false;

    size_t pt_len = 2 + nl + 1 + el + 4 + o->data_len;
    if(pt_len > SIZE_MAX - (SOV_PAD - 1)) return false;
    size_t padded = ((pt_len + SOV_PAD - 1) / SOV_PAD) * SOV_PAD;
    if(padded > UINT32_MAX || padded > SIZE_MAX - SOV_HDR_LEN - SOV_TAG_LEN) return false;

    uint8_t* pt = calloc(1, padded);
    uint8_t* buf = malloc(SOV_HDR_LEN + padded + SOV_TAG_LEN);
    if(!pt || !buf) { free(pt); free(buf); return false; }

    uint8_t* p = pt;
    *p++ = (uint8_t)nl;
    *p++ = (uint8_t)(nl >> 8);
    memcpy(p, o->name, nl); p += nl;
    *p++ = (uint8_t)el;
    memcpy(p, o->ext, el); p += el;
    put32(p, (uint32_t)o->data_len); p += 4;
    if(o->data_len) memcpy(p, o->data, o->data_len);

    memset(buf, 0, SOV_HDR_LEN);
    memcpy(buf, SOV_MAGIC, 4);
    buf[4] = SOV_VERSION;
    /* buf[5] kind stays 0: file type is not leaked */
    furi_hal_random_fill_buf(buf + 8, SOV_IV_LEN);
    put32(buf + 24, (uint32_t)padded);

    uint8_t aad[SOV_HDR_LEN + SOV_ID_LEN];
    build_aad(aad, buf, id);

    bool ok = aead_seal(key, buf + 8, aad, sizeof(aad), pt, buf + SOV_HDR_LEN, padded,
                        buf + SOV_HDR_LEN + padded);

    sov_secure_zero(pt, padded);
    free(pt);
    if(!ok) {
        sov_secure_zero(buf, SOV_HDR_LEN + padded + SOV_TAG_LEN);
        free(buf);
        return false;
    }
    *out = buf;
    *out_len = SOV_HDR_LEN + padded + SOV_TAG_LEN;
    return true;
}

bool sov_open(
    const uint8_t key[SOV_KEY_LEN], const char* id, const uint8_t* in, size_t n, SovObject* o) {
    if(!key || !id || !in || !o || strlen(id) < SOV_ID_LEN || n < SOV_HDR_LEN + SOV_TAG_LEN ||
       memcmp(in, SOV_MAGIC, 4) || (in[4] != SOV_VERSION && in[4] != SOV_VERSION_LEGACY)) {
        return false;
    }

    uint32_t ct = get32(in + 24);
    if(ct == 0 || (size_t)ct + SOV_HDR_LEN + SOV_TAG_LEN != n) {
        return false;
    }

    uint8_t* pt = malloc(ct);
    if(!pt) return false;

    uint8_t aad[SOV_HDR_LEN + SOV_ID_LEN];
    size_t aad_len;
    if(in[4] == SOV_VERSION) {
        build_aad(aad, in, id);          // v2: header || id
        aad_len = sizeof(aad);
    } else {
        memcpy(aad, in, SOV_HDR_LEN);    // v1 (legacy, read-only): header only
        aad_len = SOV_HDR_LEN;
    }

    if(!aead_open(key, in + 8, aad, aad_len, in + SOV_HDR_LEN, pt, ct, in + SOV_HDR_LEN + ct)) {
        sov_secure_zero(pt, ct);
        free(pt);
        return false;
    }

    const uint8_t* p = pt;
    const uint8_t* end = pt + ct;
    memset(o, 0, sizeof(*o));

    bool ok = false;
    do {
        if((size_t)(end - p) < 2) break;
        size_t nl = p[0] | ((size_t)p[1] << 8);
        p += 2;
        if(nl >= sizeof(o->name) || (size_t)(end - p) < nl + 1) break;
        memcpy(o->name, p, nl);
        p += nl;

        size_t el = *p++;
        if(el >= sizeof(o->ext) || (size_t)(end - p) < el + 4) break;
        memcpy(o->ext, p, el);
        p += el;

        size_t dl = get32(p);
        p += 4;
        if((size_t)(end - p) < dl) break;

        o->data = malloc(dl ? dl : 1);
        if(!o->data) break;
        if(dl) memcpy(o->data, p, dl);
        o->data_len = dl;

        SovKind k;
        o->kind = sov_kind_from_ext(o->ext, &k) ? k : SovKindNone;
        ok = true;
    } while(0);

    sov_secure_zero(pt, ct);
    free(pt);
    if(!ok) sov_object_wipe_free(o);
    return ok;
}

void sov_object_wipe_free(SovObject* o) {
    if(!o) return;
    if(o->data) {
        sov_secure_zero(o->data, o->data_len);
        free(o->data);
    }
    memset(o, 0, sizeof(*o));
}

/* ---- PIN -> wrap key: PBKDF2-HMAC-SHA256, then device-unique enclave encryption ---- */
static bool derive_wrap_key(
    const char* pin, const uint8_t* salt, uint32_t iters, uint8_t out[SOV_KEY_LEN]) {
    uint8_t stretched[SOV_KEY_LEN] = {0};
    bool ok = false;
    bool enclave_loaded = false;

    if(!pin || !salt || !out || iters < SOV_KDF_ITERS_MIN || iters > SOV_KDF_ITERS_MAX) goto cleanup;
    size_t pin_len = strlen(pin);
    if(pin_len == 0 || pin_len > 32) goto cleanup;

    sov_pbkdf2_sha256((const uint8_t*)pin, pin_len, salt, 16, iters, stretched, SOV_KEY_LEN);

    /* [HAL] device-unique enclave key */
    if(!furi_hal_crypto_enclave_ensure_key(ENCLAVE_SLOT)) goto cleanup;
    if(!furi_hal_crypto_enclave_load_key(ENCLAVE_SLOT, salt)) goto cleanup;
    enclave_loaded = true;
    ok = furi_hal_crypto_encrypt(stretched, out, SOV_KEY_LEN);

cleanup:
    if(enclave_loaded) furi_hal_crypto_enclave_unload_key(ENCLAVE_SLOT);
    sov_secure_zero(stretched, sizeof(stretched));
    if(!ok && out) sov_secure_zero(out, SOV_KEY_LEN);
    return ok;
}

/* aes.key = ver(1) | iters(4) | salt(16) | iv(16) | wrapped(32) | tag(16)   (85 bytes)
 * AAD = ver | iters | salt (first 21 bytes) */
#define KF_AAD_LEN 21
#define KF_IV      21
#define KF_CT      37
#define KF_TAG     69

bool sov_wrap_session_key(
    const char* pin, const uint8_t sk[SOV_KEY_LEN], uint8_t* out, size_t* out_len) {
    if(!pin || !sk || !out || !out_len) return false;
    *out_len = 0;

    uint8_t wk[SOV_KEY_LEN] = {0};
    out[0] = SOV_KEYFILE_VER;
    put32(out + 1, SOV_KDF_ITERS_DEFAULT);
    furi_hal_random_fill_buf(out + 5, 16);          // salt
    furi_hal_random_fill_buf(out + KF_IV, 16);      // iv (first 12 bytes used)

    bool ok = derive_wrap_key(pin, out + 5, SOV_KDF_ITERS_DEFAULT, wk) &&
              aead_seal(wk, out + KF_IV, out, KF_AAD_LEN, sk, out + KF_CT, SOV_KEY_LEN,
                        out + KF_TAG);
    sov_secure_zero(wk, sizeof(wk));
    if(!ok) {
        sov_secure_zero(out, SOV_KEYFILE_LEN);
        return false;
    }
    *out_len = SOV_KEYFILE_LEN;
    return true;
}

bool sov_unwrap_session_key(
    const char* pin, const uint8_t* in, size_t n, uint8_t sk[SOV_KEY_LEN]) {
    if(!pin || !in || !sk) return false;

    uint32_t iters;
    const uint8_t *salt, *iv, *ct, *tag;
    size_t aad_len;
    if(n == SOV_KEYFILE_LEGACY_LEN) {            // v1: salt|iv|wrapped|tag, AAD = salt
        iters = SOV_KDF_ITERS_LEGACY;
        salt = in; iv = in + 16; ct = in + 32; tag = in + 64;
        aad_len = 16;
    } else if(n == SOV_KEYFILE_LEN && in[0] == SOV_KEYFILE_VER) {
        iters = get32(in + 1);
        salt = in + 5; iv = in + KF_IV; ct = in + KF_CT; tag = in + KF_TAG;
        aad_len = KF_AAD_LEN;
    } else {
        return false;
    }

    uint8_t wk[SOV_KEY_LEN] = {0};
    bool ok = derive_wrap_key(pin, salt, iters, wk) &&
              aead_open(wk, iv, in, aad_len, ct, sk, SOV_KEY_LEN, tag);
    sov_secure_zero(wk, sizeof(wk));
    if(!ok) sov_secure_zero(sk, SOV_KEY_LEN);
    return ok;
}
