/* Host mock of the Flipper crypto HAL, backed by OpenSSL. TEST ONLY. */
#include "stubs/furi_hal_crypto.h"
#include "stubs/furi_hal_random.h"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <string.h>

uint8_t mock_device_key[32] = {0xA5};   /* "enclave unique key"; tests may change it */
static uint8_t cur_key[32], cur_iv[16];
static bool loaded;

void furi_hal_random_fill_buf(uint8_t* b, uint32_t n) { RAND_bytes(b, n); }


bool furi_hal_crypto_enclave_ensure_key(uint8_t s) { (void)s; return true; }
bool furi_hal_crypto_enclave_load_key(uint8_t s, const uint8_t* iv) {
    (void)s; memcpy(cur_key, mock_device_key, 32); memcpy(cur_iv, iv, 16); loaded = true; return true;
}
bool furi_hal_crypto_enclave_unload_key(uint8_t s) { (void)s; loaded = false; memset(cur_key, 0, 32); return true; }

bool furi_hal_crypto_encrypt(const uint8_t* in, uint8_t* out, size_t n) {
    if(!loaded) return false;
    EVP_CIPHER_CTX* c = EVP_CIPHER_CTX_new(); int l = 0, l2 = 0;
    EVP_EncryptInit_ex(c, EVP_aes_256_cbc(), NULL, cur_key, cur_iv);
    EVP_CIPHER_CTX_set_padding(c, 0);
    EVP_EncryptUpdate(c, out, &l, in, n); EVP_EncryptFinal_ex(c, out + l, &l2);
    EVP_CIPHER_CTX_free(c); return true;
}

FuriHalCryptoGCMState furi_hal_crypto_gcm_encrypt_and_tag(const uint8_t* key, const uint8_t* iv, const uint8_t* aad, size_t al, const uint8_t* in, uint8_t* out, size_t n, uint8_t* tag) {
    EVP_CIPHER_CTX* c = EVP_CIPHER_CTX_new(); int l = 0;
    EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL);
    EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, 12, NULL);
    EVP_EncryptInit_ex(c, NULL, NULL, key, iv);
    if(al) EVP_EncryptUpdate(c, NULL, &l, aad, al);
    EVP_EncryptUpdate(c, out, &l, in, n); EVP_EncryptFinal_ex(c, out + l, &l);
    EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, tag); EVP_CIPHER_CTX_free(c);
    return FuriHalCryptoGCMStateOk;
}
FuriHalCryptoGCMState furi_hal_crypto_gcm_decrypt_and_verify(const uint8_t* key, const uint8_t* iv, const uint8_t* aad, size_t al, const uint8_t* in, uint8_t* out, size_t n, const uint8_t* tag) {
    EVP_CIPHER_CTX* c = EVP_CIPHER_CTX_new(); int l = 0;
    EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL);
    EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, 12, NULL);
    EVP_DecryptInit_ex(c, NULL, NULL, key, iv);
    if(al) EVP_DecryptUpdate(c, NULL, &l, aad, al);
    EVP_DecryptUpdate(c, out, &l, in, n);
    EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, (void*)tag);
    int ok = EVP_DecryptFinal_ex(c, out + l, &l); EVP_CIPHER_CTX_free(c);
    return ok > 0 ? FuriHalCryptoGCMStateOk : FuriHalCryptoGCMStateAuthFailure;
}
