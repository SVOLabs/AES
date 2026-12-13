#include "aes_store.h"
#include <furi_hal_random.h>
#include <furi_hal_rtc.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#define KEY_PATH AES_DIR "/aes.key"
#define IDX_PATH AES_DIR "/aes.idx"

static bool read_all(const char* path, uint8_t** buf, size_t* len) {
    Storage* st = furi_record_open(RECORD_STORAGE);
    File* f = storage_file_alloc(st);
    bool ok = false;
    if(storage_file_open(f, path, FSAM_READ, FSOM_OPEN_EXISTING)) {
        uint64_t sz = storage_file_size(f);
        if(sz > 0 && sz <= AES_MAX_FILE + 1024) {
            *buf = malloc(sz);
            if(*buf && storage_file_read(f, *buf, sz) == sz) {
                *len = sz;
                ok = true;
            } else {
                free(*buf);
                *buf = NULL;
            }
        }
    }
    storage_file_close(f);
    storage_file_free(f);
    furi_record_close(RECORD_STORAGE);
    return ok;
}

/* write <path>.tmp, then swap. A crash between remove and rename leaves the .tmp,
   which aes_store_init() promotes on next start. */
static bool write_atomic(const char* path, const uint8_t* buf, size_t len) {
    Storage* st = furi_record_open(RECORD_STORAGE);
    FuriString* tmp = furi_string_alloc_printf("%s.tmp", path);
    File* f = storage_file_alloc(st);
    bool ok = storage_file_open(f, furi_string_get_cstr(tmp), FSAM_WRITE, FSOM_CREATE_ALWAYS) &&
              storage_file_write(f, buf, len) == len;
    storage_file_close(f);
    storage_file_free(f);
    if(ok) {
        storage_common_remove(st, path);
        ok = storage_common_rename(st, furi_string_get_cstr(tmp), path) == FSE_OK;
    }
    furi_string_free(tmp);
    furi_record_close(RECORD_STORAGE);
    return ok;
}

static void recover(Storage* st, const char* path) {
    FuriString* tmp = furi_string_alloc_printf("%s.tmp", path);
    if(!storage_file_exists(st, path) && storage_file_exists(st, furi_string_get_cstr(tmp)))
        storage_common_rename(st, furi_string_get_cstr(tmp), path);
    furi_string_free(tmp);
}

bool aes_store_init(void) {
    Storage* st = furi_record_open(RECORD_STORAGE);
    storage_simply_mkdir(st, EXT_PATH("apps_data"));
    storage_simply_mkdir(st, AES_DIR);
    recover(st, KEY_PATH);
    recover(st, IDX_PATH);
    furi_record_close(RECORD_STORAGE);
    return true;
}

bool aes_store_has_key(void) {
    Storage* st = furi_record_open(RECORD_STORAGE);
    bool r = storage_file_exists(st, KEY_PATH);
    furi_record_close(RECORD_STORAGE);
    return r;
}

bool aes_key_create(const char* pin, uint8_t key_out[SOV_KEY_LEN]) {
    uint8_t blob[80];
    size_t n = 0;
    furi_hal_random_fill_buf(key_out, SOV_KEY_LEN);
    if(!sov_wrap_session_key(pin, key_out, blob, &n) || !write_atomic(KEY_PATH, blob, n)) {
        sov_secure_zero(key_out, SOV_KEY_LEN);
        return false;
    }
    return true;
}

bool aes_key_unlock(const char* pin, uint8_t key_out[SOV_KEY_LEN]) {
    uint8_t* blob = NULL;
    size_t n = 0;
    if(!read_all(KEY_PATH, &blob, &n)) return false;
    bool ok = sov_unwrap_session_key(pin, blob, n, key_out);
    free(blob);
    return ok;
}

/* ---- index: one sealed container whose payload is text lines
        id|kind|ext|ts|name\n  ---- */

void aes_store_clear(AesStore* s) {
    if(s->entries) {
        sov_secure_zero(s->entries, sizeof(AesEntry) * AES_MAX_ENTRIES);
        free(s->entries);
    }
    s->entries = NULL;
    s->count = 0;
}

AesEntry* aes_store_find(AesStore* s, const char* id) {
    for(size_t i = 0; i < s->count; i++)
        if(strcmp(s->entries[i].id, id) == 0) return &s->entries[i];
    return NULL;
}

bool aes_index_save(AesStore* s, const uint8_t key[SOV_KEY_LEN]) {
    size_t cap = s->count * 128 + 16, n = 0;
    char* txt = malloc(cap);
    if(!txt) return false;
    for(size_t i = 0; i < s->count; i++) {
        AesEntry* e = &s->entries[i];
        n += snprintf(txt + n, cap - n, "%s|%d|%s|%lu|%s\n", e->id, e->kind, e->ext,
                      (unsigned long)e->ts, e->name);
    }
    SovObject o;
    memset(&o, 0, sizeof(o));
    strcpy(o.name, "index");
    strcpy(o.ext, ".idx");
    o.data = (uint8_t*)txt;
    o.data_len = n;
    uint8_t* out = NULL;
    size_t out_len = 0;
    bool ok = sov_seal(key, &o, &out, &out_len) && write_atomic(IDX_PATH, out, out_len);
    sov_secure_zero(txt, cap);
    free(txt);
    free(out);
    return ok;
}


bool aes_index_load(AesStore* s, const uint8_t key[SOV_KEY_LEN]) {
    aes_store_clear(s);

    s->entries = calloc(AES_MAX_ENTRIES, sizeof(AesEntry));
    if(!s->entries) return false;

    uint8_t* blob = NULL;
    size_t n = 0;

    // Check whether the index file actually exists.
    Storage* st = furi_record_open(RECORD_STORAGE);
    bool exists = storage_file_exists(st, IDX_PATH);
    furi_record_close(RECORD_STORAGE);

    // No index file means this is a genuinely new vault.
    if(!exists) {
        s->count = 0;
        return true;
    }

    // Index exists but cannot be read: fail closed.
    if(!read_all(IDX_PATH, &blob, &n)) {
        return false;
    }

    SovObject o;
    bool ok = sov_open(key, blob, n, &o);
    free(blob);

    if(!ok) return false; // Tampered or wrong key.

    char* txt = realloc(o.data, o.data_len + 1);
    if(!txt) {
        sov_object_wipe_free(&o);
        return false;
    }

    txt[o.data_len] = 0;
    o.data = (uint8_t*)txt;

    char* line = txt;

    while(line && *line && s->count < AES_MAX_ENTRIES) {
        char* nl = strchr(line, '\n');
        if(nl) *nl = 0;

        char* f[5];
        char* p = line;
        int i = 0;

        for(; i < 4; i++) {
            f[i] = p;

            char* bar = strchr(p, '|');
            if(!bar) break;

            *bar = 0;
            p = bar + 1;
        }

        if(i == 4) {
            f[4] = p;

            AesEntry* e = &s->entries[s->count];

            if(strlen(f[0]) == AES_ID_LEN &&
               strlen(f[2]) < sizeof(e->ext) &&
               strlen(f[4]) < sizeof(e->name)) {

                strcpy(e->id, f[0]);
                e->kind = (SovKind)atoi(f[1]);
                strcpy(e->ext, f[2]);
                e->ts = (uint32_t)strtoul(f[3], NULL, 10);
                strcpy(e->name, f[4]);

                s->count++;
            }
        }

        line = nl ? nl + 1 : NULL;
    }

    o.data = (uint8_t*)txt;
    sov_object_wipe_free(&o);

    return true;
}


/* ---- objects ---- */

bool aes_name_ok(const char* name) {
    size_t n = strlen(name);
    if(n == 0 || n >= 33) return false;
    for(size_t i = 0; i < n; i++)
        if(name[i] == '/' || name[i] == '\\' || name[i] == '|' || (uint8_t)name[i] < 0x20)
            return false;
    return true;
}

bool aes_kind_from_ext(const char* ext, SovKind* k) {
    if(!strcmp(ext, ".nfc")) *k = SovKindNfc;
    else if(!strcmp(ext, ".rfid")) *k = SovKindRfid;
    else if(!strcmp(ext, ".ir")) *k = SovKindIr;
    else if(!strcmp(ext, ".picopass")) *k = SovKindPicopass;
    else return false;
    return true;
}

static void make_path(char* out, size_t n, const char* id) {
    snprintf(out, n, "%s/%s.sov", AES_DIR, id);
}

bool aes_store_put(AesStore* s, const uint8_t key[SOV_KEY_LEN], SovObject* obj, char id[AES_ID_LEN + 1]) {
    if(!s->entries || s->count >= AES_MAX_ENTRIES || obj->data_len > AES_MAX_FILE) return false;
    uint8_t rnd[AES_ID_LEN / 2];
    furi_hal_random_fill_buf(rnd, sizeof(rnd));
    for(int i = 0; i < AES_ID_LEN / 2; i++) snprintf(id + i * 2, 3, "%02x", rnd[i]);

    uint8_t* out = NULL;
    size_t out_len = 0;
    if(!sov_seal(key, obj, &out, &out_len)) return false;
    char path[96];
    make_path(path, sizeof(path), id);
    bool ok = write_atomic(path, out, out_len);
    free(out);
    if(!ok) return false;

    AesEntry* e = &s->entries[s->count++];
    memset(e, 0, sizeof(*e));
    strcpy(e->id, id);
    e->kind = obj->kind;
    strncpy(e->ext, obj->ext, sizeof(e->ext) - 1);
    strncpy(e->name, obj->name, sizeof(e->name) - 1);
    e->ts = furi_hal_rtc_get_timestamp();
    return aes_index_save(s, key);
}

bool aes_store_get(const uint8_t key[SOV_KEY_LEN], const char* id, SovObject* obj) {
    char path[96];
    make_path(path, sizeof(path), id);
    uint8_t* blob = NULL;
    size_t n = 0;
    if(!read_all(path, &blob, &n)) return false;
    bool ok = sov_open(key, blob, n, obj);   // tag check happens before any parsing
    free(blob);
    return ok;
}

bool aes_store_remove(AesStore* s, const uint8_t key[SOV_KEY_LEN], const char* id) {
    AesEntry* e = aes_store_find(s, id);
    if(!e) return false;

    size_t idx = e - s->entries;
    memmove(e, e + 1, (s->count - idx - 1) * sizeof(AesEntry));
    s->count--;

    bool ok = aes_index_save(s, key);

    char path[96];
    make_path(path, sizeof(path), id);

    Storage* st = furi_record_open(RECORD_STORAGE);

    /* Best-effort secure delete */
    File* f = storage_file_alloc(st);

    if(storage_file_open(f, path, FSAM_WRITE, FSOM_OPEN_EXISTING)) {
        uint64_t left = storage_file_size(f);
        uint8_t buf[256];

        while(left) {
            size_t n = left > sizeof(buf) ? sizeof(buf) : (size_t)left;

            furi_hal_random_fill_buf(buf, n);

            if(storage_file_write(f, buf, n) != n) break;

            left -= n;
        }

        storage_file_sync(f);
    }

    storage_file_close(f);
    storage_file_free(f);

    storage_common_remove(st, path);

    furi_record_close(RECORD_STORAGE);

    return ok;
}

bool aes_store_rename(AesStore* s, const uint8_t key[SOV_KEY_LEN], const char* id, const char* name) {
    AesEntry* e = aes_store_find(s, id);
    if(!e || !aes_name_ok(name)) return false;
    strncpy(e->name, name, sizeof(e->name) - 1);
    return aes_index_save(s, key);   // on-disk filename never changes
}

bool aes_store_export(const uint8_t key[SOV_KEY_LEN], const char* id) {
    SovObject o;
    if(!aes_store_get(key, id, &o)) return false;
    const char* dir = o.kind == SovKindNfc ? "/ext/nfc" :
                      o.kind == SovKindRfid ? "/ext/lfrfid" :
                      o.kind == SovKindIr ? "/ext/infrared" :
                      o.kind == SovKindPicopass ? "/ext/picopass" : NULL;
    bool ok = false;
    if(dir && aes_name_ok(o.name)) {
        char path[128];
        snprintf(path, sizeof(path), "%s/%s%s", dir, o.name, o.ext);
        ok = write_atomic(path, o.data, o.data_len);   // plaintext hits the SD card here
    }
    sov_object_wipe_free(&o);
    return ok;
}
