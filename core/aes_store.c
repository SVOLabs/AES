#include "aes_store.h"
#include <furi_hal_random.h>
#include <furi_hal_rtc.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#define KEY_PATH AES_DIR "/aes.key"
#define KEY_BAK  AES_DIR "/aes.key.bak"
#define IDX_PATH AES_DIR "/aes.idx"

/* ------------------------------------------------------------------ file helpers */

static bool read_all(const char* path, uint8_t** buf, size_t* len) {
    Storage* st = furi_record_open(RECORD_STORAGE);
    File* f = storage_file_alloc(st);
    bool ok = false;
    *buf = NULL;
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

static bool exists(const char* path) {
    Storage* st = furi_record_open(RECORD_STORAGE);
    bool r = storage_file_exists(st, path);
    furi_record_close(RECORD_STORAGE);
    return r;
}

/* write <path>.tmp, then swap. A crash between remove and rename leaves the .tmp,
   which aes_store_init() promotes on next start. */
static bool write_atomic(const char* path, const uint8_t* buf, size_t len) {
    Storage* st = furi_record_open(RECORD_STORAGE);
    FuriString* tmp = furi_string_alloc_printf("%s.tmp", path);
    File* f = storage_file_alloc(st);
    bool ok = storage_file_open(f, furi_string_get_cstr(tmp), FSAM_WRITE, FSOM_CREATE_ALWAYS) &&
              storage_file_write(f, buf, len) == len;
    if(ok) storage_file_sync(f);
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

void aes_secure_remove(const char* path) {
    Storage* st = furi_record_open(RECORD_STORAGE);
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
}

static void recover(Storage* st, const char* path) {
    FuriString* tmp = furi_string_alloc_printf("%s.tmp", path);
    if(!storage_file_exists(st, path) && storage_file_exists(st, furi_string_get_cstr(tmp)))
        storage_common_rename(st, furi_string_get_cstr(tmp), path);
    furi_string_free(tmp);
}

static bool valid_id(const char* id) {
    if(!id || strlen(id) != AES_ID_LEN) return false;
    for(size_t i = 0; i < AES_ID_LEN; i++)
        if(!((id[i] >= '0' && id[i] <= '9') || (id[i] >= 'a' && id[i] <= 'f'))) return false;
    return true;
}

static void make_path(char* out, size_t n, const char* id) {
    snprintf(out, n, "%s/%s.sov", AES_DIR, id);
}

/* Calls cb(name) for each regular file in dir. */
typedef void (*DirCb)(const char* name, void* ctx);
static void for_each_file(const char* dir_path, DirCb cb, void* ctx) {
    Storage* st = furi_record_open(RECORD_STORAGE);
    File* dir = storage_file_alloc(st);
    if(storage_dir_open(dir, dir_path)) {
        FileInfo fi;
        char name[64];
        while(storage_dir_read(dir, &fi, name, sizeof(name))) {
            if(file_info_is_dir(&fi)) continue;
            cb(name, ctx);
        }
    }
    storage_dir_close(dir);
    storage_file_free(dir);
    furi_record_close(RECORD_STORAGE);
}

static bool is_sov_name(const char* name) {
    size_t n = strlen(name);
    return n == AES_ID_LEN + 4 && !strcmp(name + AES_ID_LEN, ".sov");
}

/* Wipe every AES_DIR/tmp* directory and the files in it. */
static void wipe_tmp_dirs(void) {
    Storage* st = furi_record_open(RECORD_STORAGE);
    for(int pass = 0; pass < 16; pass++) {
        File* d = storage_file_alloc(st);
        FileInfo info;
        char name[64], dir[128] = "";
        if(storage_dir_open(d, AES_DIR)) {
            while(storage_dir_read(d, &info, name, sizeof(name))) {
                if(file_info_is_dir(&info) && strncmp(name, "tmp", 3) == 0) {
                    snprintf(dir, sizeof(dir), "%s/%s", AES_DIR, name);
                    break;
                }
            }
        }
        storage_dir_close(d);
        storage_file_free(d);
        if(!dir[0]) break;
        for(int i = 0; i < 16; i++) {
            File* f = storage_file_alloc(st);
            char path[200] = "";
            if(storage_dir_open(f, dir) && storage_dir_read(f, &info, name, sizeof(name)))
                snprintf(path, sizeof(path), "%s/%s", dir, name);
            storage_dir_close(f);
            storage_file_free(f);
            if(!path[0]) break;
            aes_secure_remove(path);
        }
        storage_common_remove(st, dir);
    }
    furi_record_close(RECORD_STORAGE);
}

static void has_sov_cb(const char* name, void* ctx) {
    if(is_sov_name(name)) *(bool*)ctx = true;
}

/* ------------------------------------------------------------------ init / key */

bool aes_store_init(void) {
    Storage* st = furi_record_open(RECORD_STORAGE);
    storage_simply_mkdir(st, EXT_PATH("apps_data"));
    storage_simply_mkdir(st, AES_DIR);
    recover(st, KEY_PATH);
    recover(st, IDX_PATH);
    furi_record_close(RECORD_STORAGE);

    /* key lost but backup present -> restore it (the file is useless without the PIN + device) */
    if(!exists(KEY_PATH) && exists(KEY_BAK)) {
        uint8_t* b = NULL;
        size_t n = 0;
        if(read_all(KEY_BAK, &b, &n)) {
            write_atomic(KEY_PATH, b, n);
            free(b);
        }
    }
    wipe_tmp_dirs(); // leftovers from a crash or power loss
    return true;
}

bool aes_store_has_key(void) {
    return exists(KEY_PATH);
}

bool aes_store_has_data(void) {
    bool any = exists(IDX_PATH);
    for_each_file(AES_DIR, has_sov_cb, &any);
    return any;
}

bool aes_key_create(const char* pin, uint8_t key_out[SOV_KEY_LEN]) {
    uint8_t blob[SOV_KEYFILE_LEN];
    size_t n = 0;
    furi_hal_random_fill_buf(key_out, SOV_KEY_LEN);
    if(!sov_wrap_session_key(pin, key_out, blob, &n) || !write_atomic(KEY_PATH, blob, n)) {
        sov_secure_zero(key_out, SOV_KEY_LEN);
        return false;
    }
    write_atomic(KEY_BAK, blob, n);   // best effort: same wrapped blob, still needs PIN + this Flipper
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

/* ------------------------------------------------------------------ index
   one sealed container whose payload is text lines  id|kind|ext|ts|name\n  */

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
    bool ok = true;
    for(size_t i = 0; i < s->count && ok; i++) {
        AesEntry* e = &s->entries[i];
        int w = snprintf(txt + n, cap - n, "%s|%d|%s|%lu|%s\n", e->id, (int)e->kind, e->ext,
                         (unsigned long)e->ts, e->name);
        if(w < 0 || (size_t)w >= cap - n) ok = false;   // would truncate: refuse, never overflow
        else n += (size_t)w;
    }
    uint8_t* out = NULL;
    size_t out_len = 0;
    if(ok) {
        SovObject o;
        memset(&o, 0, sizeof(o));
        strcpy(o.name, "index");
        strcpy(o.ext, ".idx");
        o.data = (uint8_t*)txt;
        o.data_len = n;
        ok = sov_seal(key, SOV_INDEX_ID, &o, &out, &out_len) && write_atomic(IDX_PATH, out, out_len);
    }
    sov_secure_zero(txt, cap);
    free(txt);
    free(out);
    return ok;
}

bool aes_index_load(AesStore* s, const uint8_t key[SOV_KEY_LEN]) {
    aes_store_clear(s);
    s->entries = calloc(AES_MAX_ENTRIES, sizeof(AesEntry));
    if(!s->entries) return false;

    /* Only a genuinely ABSENT index means "empty vault". An index that exists but cannot be
       read must fail closed -- otherwise the next save would overwrite the real one. */
    if(!exists(IDX_PATH)) return true;

    uint8_t* blob = NULL;
    size_t n = 0;
    if(!read_all(IDX_PATH, &blob, &n)) return false;

    SovObject o;
    bool ok = sov_open(key, SOV_INDEX_ID, blob, n, &o);
    free(blob);
    if(!ok) return false;   // tampered, rolled to another id, or wrong key

    char* txt = realloc(o.data, o.data_len + 1);
    if(!txt) { sov_object_wipe_free(&o); return false; }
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
            int kind = atoi(f[1]);
            if(valid_id(f[0]) && kind >= SovKindNfc && kind <= SovKindPicopass &&
               strlen(f[2]) < sizeof(e->ext) && strlen(f[4]) < sizeof(e->name)) {
                strcpy(e->id, f[0]);
                e->kind = (SovKind)kind;
                strcpy(e->ext, f[2]);
                e->ts = (uint32_t)strtoul(f[3], NULL, 10);
                strcpy(e->name, f[4]);
                s->count++;
            }
        }
        line = nl ? nl + 1 : NULL;
    }
    sov_object_wipe_free(&o);
    return true;
}

typedef struct {
    AesStore* s;
    const uint8_t* key;
} RebuildCtx;

static void rebuild_cb(const char* name, void* ctx) {
    RebuildCtx* r = ctx;
    if(!is_sov_name(name) || r->s->count >= AES_MAX_ENTRIES) return;
    char id[AES_ID_LEN + 1];
    memcpy(id, name, AES_ID_LEN);
    id[AES_ID_LEN] = 0;
    if(!valid_id(id)) return;
    SovObject o;
    if(!aes_store_get(r->key, id, &o)) return;   // foreign / corrupt / swapped files are skipped
    AesEntry* e = &r->s->entries[r->s->count];
    memset(e, 0, sizeof(*e));
    strcpy(e->id, id);
    e->kind = o.kind;
    strncpy(e->ext, o.ext, sizeof(e->ext) - 1);
    strncpy(e->name, o.name, sizeof(e->name) - 1);
    e->ts = 0;
    if(o.kind != SovKindNone) r->s->count++;
    sov_object_wipe_free(&o);
}

bool aes_index_rebuild(AesStore* s, const uint8_t key[SOV_KEY_LEN]) {
    aes_store_clear(s);
    s->entries = calloc(AES_MAX_ENTRIES, sizeof(AesEntry));
    if(!s->entries) return false;
    RebuildCtx ctx = {s, key};
    for_each_file(AES_DIR, rebuild_cb, &ctx);
    return aes_index_save(s, key);
}

/* ------------------------------------------------------------------ objects */

bool aes_name_ok(const char* name) {
    size_t n = strlen(name);
    if(n == 0 || n > AES_NAME_MAX) return false;
    for(size_t i = 0; i < n; i++)
        if(name[i] == '/' || name[i] == '\\' || name[i] == '|' || (uint8_t)name[i] < 0x20)
            return false;
    return true;
}

bool aes_kind_from_ext(const char* ext, SovKind* k) {
    return sov_kind_from_ext(ext, k);
}

AesPutResult aes_store_put(
    AesStore* s, const uint8_t key[SOV_KEY_LEN], SovObject* obj, char id[AES_ID_LEN + 1]) {
    if(!s->entries) return AesPutFail;
    if(s->count >= AES_MAX_ENTRIES) return AesPutFull;
    if(obj->data_len > AES_MAX_FILE) return AesPutTooBig;

    char path[96];
    for(int tries = 0;; tries++) {   // pick an unused random id
        if(tries == 8) return AesPutFail;
        uint8_t rnd[AES_ID_LEN / 2];
        furi_hal_random_fill_buf(rnd, sizeof(rnd));
        for(int i = 0; i < AES_ID_LEN / 2; i++) snprintf(id + i * 2, 3, "%02x", rnd[i]);
        make_path(path, sizeof(path), id);
        if(!exists(path)) break;
    }

    uint8_t* out = NULL;
    size_t out_len = 0;
    if(!sov_seal(key, id, obj, &out, &out_len)) return AesPutFail;
    bool ok = write_atomic(path, out, out_len);
    free(out);
    if(!ok) return AesPutFail;

    AesEntry* e = &s->entries[s->count++];
    memset(e, 0, sizeof(*e));
    strcpy(e->id, id);
    e->kind = obj->kind;
    strncpy(e->ext, obj->ext, sizeof(e->ext) - 1);
    strncpy(e->name, obj->name, sizeof(e->name) - 1);
    e->ts = furi_hal_rtc_get_timestamp();
    if(!aes_index_save(s, key)) {   // roll back: no orphan file, no phantom entry
        s->count--;
        memset(e, 0, sizeof(*e));
        aes_secure_remove(path);
        return AesPutFail;
    }
    return AesPutOk;
}

bool aes_store_get(const uint8_t key[SOV_KEY_LEN], const char* id, SovObject* obj) {
    if(!valid_id(id)) return false;
    char path[96];
    make_path(path, sizeof(path), id);
    uint8_t* blob = NULL;
    size_t n = 0;
    if(!read_all(path, &blob, &n)) return false;
    bool ok = sov_open(key, id, blob, n, obj);   // tag (header + id) is checked before any parsing
    free(blob);
    return ok;
}

bool aes_store_remove(AesStore* s, const uint8_t key[SOV_KEY_LEN], const char* id) {
    AesEntry* e = aes_store_find(s, id);
    if(!e) return false;
    size_t idx = e - s->entries;
    memmove(e, e + 1, (s->count - idx - 1) * sizeof(AesEntry));
    s->count--;
    memset(&s->entries[s->count], 0, sizeof(AesEntry));
    bool ok = aes_index_save(s, key);
    char path[96];
    make_path(path, sizeof(path), id);
    aes_secure_remove(path);
    return ok;
}

bool aes_store_rename(
    AesStore* s, const uint8_t key[SOV_KEY_LEN], const char* id, const char* name) {
    AesEntry* e = aes_store_find(s, id);
    if(!e || !aes_name_ok(name)) return false;
    strncpy(e->name, name, sizeof(e->name) - 1);
    return aes_index_save(s, key);   // on-disk filename never changes
}

static const char* dir_for_kind(SovKind k) {
    return k == SovKindNfc      ? "/ext/nfc" :
           k == SovKindRfid     ? "/ext/lfrfid" :
           k == SovKindIr       ? "/ext/infrared" :
           k == SovKindPicopass ? "/ext/picopass" :
                                  NULL;
}

bool aes_store_export(const uint8_t key[SOV_KEY_LEN], const char* id) {
    SovObject o;
    if(!aes_store_get(key, id, &o)) return false;
    const char* dir = dir_for_kind(o.kind);
    bool ok = false;
    if(dir && aes_name_ok(o.name)) {
        /* never overwrite an existing file: name, name_1, name_2 ... */
        char path[128];
        for(int i = 0; i < 100 && !ok; i++) {
            if(i == 0) snprintf(path, sizeof(path), "%s/%s%s", dir, o.name, o.ext);
            else snprintf(path, sizeof(path), "%s/%s_%d%s", dir, o.name, i, o.ext);
            if(exists(path)) continue;
            ok = write_atomic(path, o.data, o.data_len);   // plaintext hits the SD card here
            break;
        }
    }
    sov_object_wipe_free(&o);
    return ok;
}

bool aes_store_export_temp(const uint8_t key[SOV_KEY_LEN], const char* id, char* path_out, size_t n) {
    SovObject o;
    if(!aes_store_get(key, id, &o)) return false;
    bool ok = false;
    if(aes_name_ok(o.name) && o.kind != SovKindNone) {
        snprintf(path_out, n, "%s/tmp%08lx", AES_DIR, (unsigned long)furi_hal_random_get());
        Storage* st = furi_record_open(RECORD_STORAGE);
        storage_simply_mkdir(st, path_out);
        furi_record_close(RECORD_STORAGE);
        size_t used = strlen(path_out);
        snprintf(path_out + used, n - used, "/%s%s", o.name, o.ext);
        ok = write_atomic(path_out, o.data, o.data_len);
    }
    sov_object_wipe_free(&o);
    return ok;
}
