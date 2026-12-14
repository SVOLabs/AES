#pragma once
#include <stdint.h>
#include <stddef.h>

/* Self-contained SHA-256 / HMAC-SHA256 / PBKDF2-HMAC-SHA256.
 * Bundled so the .fap does not depend on firmware-exported mbedtls symbols. */
void sov_sha256(const uint8_t* in, size_t len, uint8_t out[32]);
void sov_hmac_sha256(
    const uint8_t* key, size_t key_len, const uint8_t* msg, size_t msg_len, uint8_t out[32]);
void sov_pbkdf2_sha256(
    const uint8_t* pw, size_t pw_len, const uint8_t* salt, size_t salt_len,
    uint32_t iters, uint8_t* out, size_t out_len);
