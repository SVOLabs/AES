#pragma once
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#define FURI_HAL_CRYPTO_ENCLAVE_UNIQUE_KEY_SLOT 1
typedef enum { FuriHalCryptoGCMStateOk = 0, FuriHalCryptoGCMStateError = 1, FuriHalCryptoGCMStateAuthFailure = 2 } FuriHalCryptoGCMState;
bool furi_hal_crypto_encrypt(const uint8_t* in, uint8_t* out, size_t n);
FuriHalCryptoGCMState furi_hal_crypto_gcm_encrypt_and_tag(const uint8_t* key, const uint8_t* iv, const uint8_t* aad, size_t aad_len, const uint8_t* in, uint8_t* out, size_t n, uint8_t* tag);
FuriHalCryptoGCMState furi_hal_crypto_gcm_decrypt_and_verify(const uint8_t* key, const uint8_t* iv, const uint8_t* aad, size_t aad_len, const uint8_t* in, uint8_t* out, size_t n, const uint8_t* tag);
bool furi_hal_crypto_enclave_ensure_key(uint8_t slot);
bool furi_hal_crypto_enclave_load_key(uint8_t slot, const uint8_t* iv);
bool furi_hal_crypto_enclave_unload_key(uint8_t slot);
