#pragma once
#include <furi.h>
#include <storage/storage.h>
#include "sov_format.h"

#define AES_DIR         EXT_PATH("apps_data/sov")
#define AES_TMP_DIR     EXT_PATH("apps_data/sov/tmp")   // plaintext for "emulate via stock app"
#define AES_ID_LEN      SOV_ID_LEN
#define AES_MAX_ENTRIES 128
#define AES_MAX_FILE    32768   // refuse bigger inputs (RAM is tiny)
#define AES_NAME_MAX    32      // characters, excluding extension

typedef struct {
    char id[AES_ID_LEN + 1];   // random hex, also the on-disk name: <id>.sov
    SovKind kind;
    char ext[12];
    char name[64];
    uint32_t ts;
} AesEntry;

typedef struct {
    AesEntry* entries;   // decrypted index, RAM only
    size_t count;
} AesStore;

typedef enum { AesPutOk, AesPutFull, AesPutTooBig, AesPutFail } AesPutResult;

bool aes_store_init(void);                       // mkdir, crash recovery, wipe tmp dir
bool aes_store_has_key(void);
bool aes_store_has_data(void);                   // aes.idx or any <id>.sov exists
bool aes_key_create(const char* pin, uint8_t key_out[SOV_KEY_LEN]);   // first run (+ backup copy)
bool aes_key_unlock(const char* pin, uint8_t key_out[SOV_KEY_LEN]);

bool aes_index_load(AesStore* s, const uint8_t key[SOV_KEY_LEN]);     // missing==empty; unreadable/tampered==false
bool aes_index_save(AesStore* s, const uint8_t key[SOV_KEY_LEN]);
bool aes_index_rebuild(AesStore* s, const uint8_t key[SOV_KEY_LEN]);  // rescan *.sov (names come from inside)
void aes_store_clear(AesStore* s);
AesEntry* aes_store_find(AesStore* s, const char* id);

bool aes_kind_from_ext(const char* ext, SovKind* kind);
AesPutResult aes_store_put(AesStore* s, const uint8_t key[SOV_KEY_LEN], SovObject* obj, char id_out[AES_ID_LEN + 1]);
bool aes_store_get(const uint8_t key[SOV_KEY_LEN], const char* id, SovObject* obj);
bool aes_store_remove(AesStore* s, const uint8_t key[SOV_KEY_LEN], const char* id);
bool aes_store_export(const uint8_t key[SOV_KEY_LEN], const char* id);   // WRITES PLAINTEXT, never overwrites
bool aes_store_export_temp(const uint8_t key[SOV_KEY_LEN], const char* id, char* path_out, size_t n);
bool aes_store_rename(AesStore* s, const uint8_t key[SOV_KEY_LEN], const char* id, const char* name);
bool aes_name_ok(const char* name);   // rejects '/', '\\', '|', control chars, empty, > AES_NAME_MAX

/* Overwrite with random bytes, sync, then delete. Best effort: SD wear-leveling can keep
 * old copies of blocks, so this is NOT a guarantee. */
void aes_secure_remove(const char* path);
