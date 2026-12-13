#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/*
 * .sov container layout (all integers little-endian)
 *
 *  offset  size  field
 *  0       4     magic "SOV1"
 *  4       1     version (1)
 *  5       1     kind: 1=nfc 2=rfid 3=ir 4=picopass
 *  6       2     reserved (0)
 *  8       12    iv (random, fresh per file)
 *  24      4     ct_len
 *  28      ct_len  ciphertext  (AES-256-GCM)
 *  28+ct_len 16  GCM tag (covers header as AAD + ciphertext)
 *
 * Plaintext inside ciphertext:
 *  u16 name_len | name | u8 ext_len | ext | u32 data_len | data | zero padding
 *  Padded up to a multiple of SOV_PAD so file size doesn't reveal card size.
 *
 * Storing the original name+ext INSIDE the ciphertext means each .sov is
 * self-describing: the index can be rebuilt, and "decrypt back to original
 * file name" works even if vault.idx.enc is lost.
 */

#define SOV_MAGIC   "SOV1"
#define SOV_VERSION 1
#define SOV_HDR_LEN 28
#define SOV_TAG_LEN 16
#define SOV_KEY_LEN 32
#define SOV_IV_LEN  12
#define SOV_PAD     256

typedef enum {
    SovKindNfc = 1,
    SovKindRfid = 2,
    SovKindIr = 3,
    SovKindPicopass = 4,
} SovKind;

typedef struct {
    char name[64];  // e.g. "office_door"
    char ext[12];   // e.g. ".nfc"
    SovKind kind;
    uint8_t* data;  // plaintext file bytes (caller owns)
    size_t data_len;
} SovObject;

// Returns malloc'd container in *out (caller frees). false on failure.
bool sov_seal(const uint8_t key[SOV_KEY_LEN], const SovObject* obj, uint8_t** out, size_t* out_len);

// Verifies tag first; only then parses. obj->data is malloc'd; call sov_object_wipe_free().
bool sov_open(const uint8_t key[SOV_KEY_LEN], const uint8_t* in, size_t in_len, SovObject* obj);

void sov_object_wipe_free(SovObject* obj);
void sov_secure_zero(void* p, size_t n);

// Key handling
bool sov_wrap_session_key(const char* pin, const uint8_t session_key[SOV_KEY_LEN],
                          uint8_t* out, size_t* out_len);   // -> vault.key.enc
bool sov_unwrap_session_key(const char* pin, const uint8_t* in, size_t in_len,
                            uint8_t session_key[SOV_KEY_LEN]);
