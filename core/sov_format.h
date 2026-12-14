#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/*
 * .sov container layout (all integers little-endian)
 *
 *  offset  size  field
 *  0       4     magic "SOV1"
 *  4       1     version (2; v1 containers are still readable, never written)
 *  5       1     kind -- ALWAYS 0 on disk (the real kind lives inside the
 *                ciphertext via the extension, so file type is not leaked)
 *  6       2     reserved (0)
 *  8       12    iv (random, fresh per file)
 *  20      4     reserved (0)
 *  24      4     ct_len
 *  28      ct_len  ciphertext  (AES-256-GCM)
 *  28+ct_len 16  GCM tag
 *
 * AAD (authenticated, not encrypted) = 28-byte header || 16-byte container ID.
 * The ID is the on-disk file name stem (<id>.sov) and is NOT stored in the file,
 * so renaming/swapping .sov files makes the tag check fail.
 *
 * Plaintext inside ciphertext:
 *  u16 name_len | name | u8 ext_len | ext | u32 data_len | data | zero padding
 *  Padded up to a multiple of SOV_PAD so file size doesn't reveal card size.
 */

#define SOV_MAGIC   "SOV1"   /* magic stays SOV1; the version byte distinguishes v1/v2 */
#define SOV_VERSION 2
#define SOV_VERSION_LEGACY 1   /* v1: plaintext kind byte, AAD = header only. READ-ONLY (migration). */
#define SOV_HDR_LEN 28
#define SOV_TAG_LEN 16
#define SOV_KEY_LEN 32
#define SOV_IV_LEN  12
#define SOV_ID_LEN  16
#define SOV_PAD     256

/* Fixed container ID used for the encrypted index (aes.idx). */
#define SOV_INDEX_ID "aes-index-000000"

/* aes.key layout (v1), 85 bytes:
 *   ver(1) | iters(4 LE) | salt(16) | iv(16) | wrapped_key(32) | tag(16)
 * AAD = ver | iters | salt   (so the iteration count cannot be downgraded). */
#define SOV_KEYFILE_VER      1
#define SOV_KEYFILE_LEN      85
#define SOV_KDF_ITERS_DEFAULT 30000UL
#define SOV_KEYFILE_LEGACY_LEN 80       /* v1 aes.key: salt|iv|wrapped|tag, 20000 iters, AAD = salt */
#define SOV_KDF_ITERS_LEGACY  20000UL
#define SOV_KDF_ITERS_MIN     1000UL
#define SOV_KDF_ITERS_MAX     2000000UL

typedef enum {
    SovKindNone = 0,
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

// id = SOV_ID_LEN chars (not NUL-terminated required). Bound into the tag.
// Returns malloc'd container in *out (caller frees). false on failure.
bool sov_seal(
    const uint8_t key[SOV_KEY_LEN],
    const char* id,
    const SovObject* obj,
    uint8_t** out,
    size_t* out_len);

// Verifies tag first (header + id); only then parses. obj->data is malloc'd;
// call sov_object_wipe_free().
bool sov_open(
    const uint8_t key[SOV_KEY_LEN],
    const char* id,
    const uint8_t* in,
    size_t in_len,
    SovObject* obj);

void sov_object_wipe_free(SovObject* obj);
void sov_secure_zero(void* p, size_t n);
bool sov_ct_equal(const void* a, const void* b, size_t n);   // constant-time compare
bool sov_kind_from_ext(const char* ext, SovKind* kind);

// Key handling. out must hold SOV_KEYFILE_LEN bytes.
bool sov_wrap_session_key(
    const char* pin,
    const uint8_t session_key[SOV_KEY_LEN],
    uint8_t* out,
    size_t* out_len);
bool sov_unwrap_session_key(
    const char* pin,
    const uint8_t* in,
    size_t in_len,
    uint8_t session_key[SOV_KEY_LEN]);
