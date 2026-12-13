
#include "sov_format.h"

#include <stdlib.h>
#include <string.h>

#include <furi.h>
#include <furi_hal_crypto.h>
#include <furi_hal_random.h>

#include <mbedtls/md.h>

#define PBKDF2_ITERS 20000
#define PBKDF2_SALT_LEN 16
#define PBKDF2_HASH_LEN 32

#define ENCLAVE_SLOT FURI_HAL_CRYPTO_ENCLAVE_UNIQUE_KEY_SLOT

void sov_secure_zero(void* p, size_t n) {
    volatile uint8_t* v = (volatile uint8_t*)p;
    while(n--) *v++ = 0;
    __asm volatile("" ::: "memory");
}

/* AES-256-GCM encryption */
static bool aead_seal(
    const uint8_t* key,
    const uint8_t* iv,
    const uint8_t* aad,
    size_t aad_len,
    const uint8_t* in,
    uint8_t* out,
    size_t len,
    uint8_t* tag) {

    return furi_hal_crypto_gcm_encrypt_and_tag(
        key, iv, aad, aad_len, in, out, len, tag
    ) == FuriHalCryptoGCMStateOk;
}

/* AES-256-GCM decryption with authentication verification */
static bool aead_open(
    const uint8_t* key,
    const uint8_t* iv,
    const uint8_t* aad,
    size_t aad_len,
    const uint8_t* in,
    uint8_t* out,
    size_t len,
    const uint8_t* tag) {

    return furi_hal_crypto_gcm_decrypt_and_verify(
        key, iv, aad, aad_len, in, out, len, tag
    ) == FuriHalCryptoGCMStateOk;
}

static void put32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static uint32_t get32(const uint8_t* p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

/*
 * PBKDF2-HMAC-SHA256.
 *
 * This implementation produces one 32-byte PBKDF2 block.
 * It uses Mbed TLS HMAC rather than the unavailable pkcs5.h API.
 */
static bool pbkdf2_sha256(
    const uint8_t* password,
    size_t password_len,
    const uint8_t* salt,
    size_t salt_len,
    uint32_t iterations,
    uint8_t output[PBKDF2_HASH_LEN]) {

    if(!password || !salt || !output ||
       password_len == 0 || iterations == 0 ||
       salt_len != PBKDF2_SALT_LEN) {
        return false;
    }

    const mbedtls_md_info_t* md =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

    if(!md) return false;

    uint8_t salt_block[PBKDF2_SALT_LEN + 4];
    uint8_t u[PBKDF2_HASH_LEN] = {0};
    uint8_t next[PBKDF2_HASH_LEN] = {0};
    uint8_t t[PBKDF2_HASH_LEN] = {0};

    bool ok = false;

    memcpy(salt_block, salt, salt_len);

    /* PBKDF2 block index 1, encoded big-endian. */
    salt_block[16] = 0;
    salt_block[17] = 0;
    salt_block[18] = 0;
    salt_block[19] = 1;

    /* U1 = HMAC(password, salt || INT_32_BE(1)) */
    if(mbedtls_md_hmac(
           md,
           password,
           password_len,
           salt_block,
           sizeof(salt_block),
           u) != 0) {
        goto cleanup;
    }

    memcpy(t, u, sizeof(t));

    /* T = U1 XOR U2 XOR ... XOR Uiterations */
    for(uint32_t i = 1; i < iterations; i++) {
        if(mbedtls_md_hmac(
               md,
               password,
               password_len,
               u,
               sizeof(u),
               next) != 0) {
            goto cleanup;
        }

        memcpy(u, next, sizeof(u));

        for(size_t j = 0; j < sizeof(t); j++) {
            t[j] ^= u[j];
        }
    }

    memcpy(output, t, sizeof(t));
    ok = true;

cleanup:
    sov_secure_zero(salt_block, sizeof(salt_block));
    sov_secure_zero(u, sizeof(u));
    sov_secure_zero(next, sizeof(next));
    sov_secure_zero(t, sizeof(t));

    if(!ok) sov_secure_zero(output, PBKDF2_HASH_LEN);

    return ok;
}

/* Seal a SOV object */
bool sov_seal(
    const uint8_t key[SOV_KEY_LEN],
    const SovObject* o,
    uint8_t** out,
    size_t* out_len) {

    if(!key || !o || !out || !out_len ||
       !o->name || !o->ext ||
       (!o->data && o->data_len != 0)) {
        return false;
    }

    *out = NULL;
    *out_len = 0;

    size_t nl = strlen(o->name);
    size_t el = strlen(o->ext);

    if(nl > UINT16_MAX || el > UINT8_MAX ||
       o->data_len > UINT32_MAX) {
        return false;
    }

    if(el > SIZE_MAX - 7 ||
       nl > SIZE_MAX - el - 7 ||
       o->data_len > SIZE_MAX - nl - el - 7) {
        return false;
    }

    size_t pt_len = 2 + nl + 1 + el + 4 + o->data_len;

    if(pt_len > SIZE_MAX - (SOV_PAD - 1)) return false;

    size_t padded =
        ((pt_len + SOV_PAD - 1) / SOV_PAD) * SOV_PAD;

    if(padded > UINT32_MAX ||
       padded > SIZE_MAX - SOV_HDR_LEN - SOV_TAG_LEN) {
        return false;
    }

    uint8_t* pt = calloc(1, padded);
    uint8_t* buf = malloc(SOV_HDR_LEN + padded + SOV_TAG_LEN);

    if(!pt || !buf) {
        free(pt);
        free(buf);
        return false;
    }

    uint8_t* p = pt;

    *p++ = (uint8_t)nl;
    *p++ = (uint8_t)(nl >> 8);

    memcpy(p, o->name, nl);
    p += nl;

    *p++ = (uint8_t)el;

    memcpy(p, o->ext, el);
    p += el;

    put32(p, (uint32_t)o->data_len);
    p += 4;

    if(o->data_len) {
        memcpy(p, o->data, o->data_len);
    }

    memcpy(buf, SOV_MAGIC, 4);

    buf[4] = SOV_VERSION;
    buf[5] = (uint8_t)o->kind;

    buf[6] = 0;
    buf[7] = 0;

    memset(buf + 20, 0, 4);

    furi_hal_random_fill_buf(buf + 8, SOV_IV_LEN);

    put32(buf + 24, (uint32_t)padded);

    bool ok = aead_seal(
        key,
        buf + 8,
        buf,
        SOV_HDR_LEN,
        pt,
        buf + SOV_HDR_LEN,
        padded,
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

/* Open and authenticate a SOV object */
bool sov_open(
    const uint8_t key[SOV_KEY_LEN],
    const uint8_t* in,
    size_t n,
    SovObject* o) {

    if(!key || !in || !o ||
       n < SOV_HDR_LEN + SOV_TAG_LEN ||
       memcmp(in, SOV_MAGIC, 4) ||
       in[4] != SOV_VERSION) {
        return false;
    }

    uint32_t ct = get32(in + 24);

    if(ct == 0 ||
       (size_t)ct > SIZE_MAX - SOV_HDR_LEN - SOV_TAG_LEN ||
       (size_t)ct + SOV_HDR_LEN + SOV_TAG_LEN != n) {
        return false;
    }

    uint8_t* pt = malloc(ct);

    if(!pt) return false;

    if(!aead_open(
           key,
           in + 8,
           in,
           SOV_HDR_LEN,
           in + SOV_HDR_LEN,
           pt,
           ct,
           in + SOV_HDR_LEN + ct)) {

        sov_secure_zero(pt, ct);
        free(pt);
        return false;
    }

    const uint8_t* p = pt;
    const uint8_t* end = pt + ct;

    memset(o, 0, sizeof(*o));
    o->kind = (SovKind)in[5];

    bool ok = false;

    do {
        if((size_t)(end - p) < 2) break;

        size_t nl = (size_t)p[0] |
                    ((size_t)p[1] << 8);
        p += 2;

        if(nl >= sizeof(o->name) ||
           (size_t)(end - p) < nl + 1) {
            break;
        }

        memcpy(o->name, p, nl);
        p += nl;

        size_t el = *p++;

        if(el >= sizeof(o->ext) ||
           (size_t)(end - p) < el + 4) {
            break;
        }

        memcpy(o->ext, p, el);
        p += el;

        size_t dl = get32(p);
        p += 4;

        if((size_t)(end - p) < dl) break;

        o->data = malloc(dl ? dl : 1);

        if(!o->data) break;

        if(dl) memcpy(o->data, p, dl);

        o->data_len = dl;
        ok = true;

    } while(0);

    sov_secure_zero(pt, ct);
    free(pt);

    if(!ok) {
        sov_object_wipe_free(o);
    }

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

/*
 * PIN -> PBKDF2-HMAC-SHA256 -> device enclave key.
 *
 * The 16-byte salt and 16-byte IV are stored in vault.key.enc.
 */
static bool derive_wrap_key(
    const char* pin,
    const uint8_t* salt,
    uint8_t out[SOV_KEY_LEN]) {

    uint8_t stretched[SOV_KEY_LEN] = {0};

    bool ok = false;
    bool enclave_loaded = false;

    if(!pin || !salt || !out) goto cleanup;

    size_t pin_len = strlen(pin);

    if(pin_len == 0 || pin_len > 32) goto cleanup;

    if(!pbkdf2_sha256(
           (const uint8_t*)pin,
           pin_len,
           salt,
           PBKDF2_SALT_LEN,
           PBKDF2_ITERS,
           stretched)) {
        goto cleanup;
    }

    if(!furi_hal_crypto_enclave_ensure_key(ENCLAVE_SLOT)) {
        goto cleanup;
    }

    if(!furi_hal_crypto_enclave_load_key(ENCLAVE_SLOT, salt)) {
        goto cleanup;
    }

    enclave_loaded = true;

    ok = furi_hal_crypto_encrypt(
        stretched,
        out,
        SOV_KEY_LEN);

cleanup:
    if(enclave_loaded) {
        furi_hal_crypto_enclave_unload_key(ENCLAVE_SLOT);
    }

    sov_secure_zero(stretched, sizeof(stretched));

    if(!ok && out) {
        sov_secure_zero(out, SOV_KEY_LEN);
    }

    return ok;
}

/*
 * vault.key.enc:
 * salt(16) | iv(16) | wrapped_key(32) | tag(16)
 */
bool sov_wrap_session_key(
    const char* pin,
    const uint8_t sk[SOV_KEY_LEN],
    uint8_t* out,
    size_t* out_len) {

    if(!pin || !sk || !out || !out_len) return false;

    *out_len = 0;

    uint8_t wk[SOV_KEY_LEN] = {0};

    /* Generate the salt and IV. */
    furi_hal_random_fill_buf(out, 32);

    if(!derive_wrap_key(pin, out, wk)) {
        sov_secure_zero(wk, sizeof(wk));
        sov_secure_zero(out, 80);
        return false;
    }

    bool ok = aead_seal(
        wk,
        out + 16,
        out,
        16,
        sk,
        out + 32,
        SOV_KEY_LEN,
        out + 64);

    sov_secure_zero(wk, sizeof(wk));

    if(!ok) {
        sov_secure_zero(out, 80);
        return false;
    }

    *out_len = 80;

    return true;
}

/* Unwrap the session key after verifying the GCM authentication tag. */
bool sov_unwrap_session_key(
    const char* pin,
    const uint8_t* in,
    size_t n,
    uint8_t sk[SOV_KEY_LEN]) {

    if(!pin || !in || !sk || n != 80) {
        return false;
    }

    uint8_t wk[SOV_KEY_LEN] = {0};

    if(!derive_wrap_key(pin, in, wk)) {
        sov_secure_zero(wk, sizeof(wk));
        sov_secure_zero(sk, SOV_KEY_LEN);
        return false;
    }

    bool ok = aead_open(
        wk,
        in + 16,
        in,
        16,
        in + 32,
        sk,
        SOV_KEY_LEN,
        in + 64);

    sov_secure_zero(wk, sizeof(wk));

    if(!ok) {
        sov_secure_zero(sk, SOV_KEY_LEN);
    }

    return ok;
}
