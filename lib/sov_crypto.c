
/*
 * UNTESTED SCAFFOLD.
 * Verify all furi_hal_crypto_* names and signatures against your SDK.
 */
#include "sov_format.h"
#include <stdlib.h>
#include <string.h>
#include <furi.h>
#include <furi_hal_crypto.h>
#include <furi_hal_random.h>
#include <mbedtls/pkcs5.h>
#include <mbedtls/md.h>

#define PBKDF2_ITERS 20000
#define ENCLAVE_SLOT FURI_HAL_CRYPTO_ENCLAVE_UNIQUE_KEY_SLOT

void sov_secure_zero(void* p, size_t n) {
    volatile uint8_t* v = (volatile uint8_t*)p;
    while(n--) *v++ = 0;
    __asm volatile("" ::: "memory");
}

/* [HAL] 1/3: AES-256-GCM seal with a RAM key. */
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
        key,
        iv,
        aad,
        aad_len,
        in,
        out,
        len,
        tag
    ) == FuriHalCryptoGCMStateOk;
}

/* [HAL] 2/3: AES-256-GCM open; MUST fail on bad tag. */
static bool aead_open(
    const uint8_t* key,
    const uint8_t* iv,
    const uint8_t* aad,
    size_t aad_len,
    const uint8_t* in,
    uint8_t* out,
    size_t len,
    const uint8_t* tag) {

    if(!furi_hal_crypto_load_key(key, iv)) return false;

    bool ok =
        furi_hal_crypto_gcm_decrypt_and_verify(
            iv, aad, aad_len, in, out, len, tag) ==
        FuriHalCryptoGcmStateOk;

    furi_hal_crypto_unload_key();
    return ok;
}

static void put32(uint8_t* p, uint32_t v) {
    p[0] = v;
    p[1] = v >> 8;
    p[2] = v >> 16;
    p[3] = v >> 24;
}

static uint32_t get32(const uint8_t* p) {
    return p[0] |
           (p[1] << 8) |
           (p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

bool sov_seal(
    const uint8_t key[SOV_KEY_LEN],
    const SovObject* o,
    uint8_t** out,
    size_t* out_len) {

    if(!key || !o || !out || !out_len || !o->name || !o->ext ||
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

    if(nl > SIZE_MAX - el - o->data_len - 7) return false;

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

    if(o->data_len) memcpy(p, o->data, o->data_len);

    memcpy(buf, SOV_MAGIC, 4);
    buf[4] = SOV_VERSION;
    buf[5] = o->kind;
    buf[6] = 0;
    buf[7] = 0;
    buf[20] = 0;
    buf[21] = 0;
    buf[22] = 0;
    buf[23] = 0;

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
    o->kind = in[5];

    bool ok = false;

    do {
        if((size_t)(end - p) < 2) break;

        size_t nl = p[0] | ((size_t)p[1] << 8);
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
 * PIN -> wrap key:
 * PBKDF2-HMAC-SHA256 followed by device-unique enclave encryption.
 */
static bool derive_wrap_key(
    const char* pin,
    const uint8_t* salt,
    uint8_t out[SOV_KEY_LEN]) {

    uint8_t stretched[SOV_KEY_LEN] = {0};
    bool ok = false;
    bool enclave_loaded = false;

    if(!pin || !salt || !out) goto cleanup;

    if(mbedtls_pkcs5_pbkdf2_hmac_ext(
           MBEDTLS_MD_SHA256,
           (const uint8_t*)pin,
           strlen(pin),
           salt,
           16,
           PBKDF2_ITERS,
           SOV_KEY_LEN,
           stretched) != 0) {
        goto cleanup;
    }

    /*
     * [HAL] Verify this function exists and is appropriate
     * for the unique-key slot in your installed SDK.
     */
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
        furi_hal_crypto_enclave_unload_key();
    }

    sov_secure_zero(stretched, sizeof(stretched));

    if(!ok && out) {
        sov_secure_zero(out, SOV_KEY_LEN);
    }

    return ok;
}

/*
 * vault.key.enc = salt(16) | iv(16) | wrapped_key(32) | tag(16)
 */
bool sov_wrap_session_key(
    const char* pin,
    const uint8_t sk[SOV_KEY_LEN],
    uint8_t* out,
    size_t* out_len) {

    if(!pin || !sk || !out || !out_len) return false;

    *out_len = 0;

    uint8_t wk[SOV_KEY_LEN] = {0};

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
