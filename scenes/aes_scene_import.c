#include "../aes.h"
#include <storage/storage.h>

/* "Encrypt a file": pick an existing .nfc/.rfid/.ir/.picopass file from the SD card,
   seal it into /ext/apps_data/aes/<random>.sov, then offer to delete the plaintext original. */

void aes_scene_import_on_enter(void* ctx) {
    AesApp* app = ctx;
    popup_reset(app->popup);
    popup_set_header(app->popup, "Pick a file...", 64, 28, AlignCenter, AlignCenter);
    view_dispatcher_switch_to_view(app->vd, AesViewPopup);
    view_dispatcher_send_custom_event(app->vd, AesEventImportPick);
}

static void show_msg(AesApp* app, const char* msg) {
    popup_reset(app->popup);
    popup_set_header(app->popup, msg, 64, 28, AlignCenter, AlignCenter);
    popup_set_timeout(app->popup, 1500);
    popup_enable_timeout(app->popup);
    view_dispatcher_switch_to_view(app->vd, AesViewPopup);
}

bool aes_scene_import_on_event(void* ctx, SceneManagerEvent ev) {
    AesApp* app = ctx;
    if(ev.type != SceneManagerEventTypeCustom || ev.event != AesEventImportPick) return false;

    DialogsApp* dialogs = furi_record_open(RECORD_DIALOGS);
    DialogsFileBrowserOptions opts;
    dialog_file_browser_set_basic_options(&opts, "*", NULL);   // verify "*" wildcard on your SDK
    FuriString* path = furi_string_alloc_set_str("/ext");
    bool picked = dialog_file_browser_show(dialogs, path, path, &opts);
    furi_record_close(RECORD_DIALOGS);

    if(!picked) {
        furi_string_free(path);
        scene_manager_previous_scene(app->sm);
        return true;
    }

    // split "/ext/nfc/office_door.nfc" -> name "office_door", ext ".nfc"
    const char* p = furi_string_get_cstr(path);
    const char* base = strrchr(p, '/');
    base = base ? base + 1 : p;
    const char* dot = strrchr(base, '.');

    SovObject o;
    memset(&o, 0, sizeof(o));
    bool ok = false;
    do {
        if(!dot || strlen(dot) >= sizeof(o.ext)) break;
        strcpy(o.ext, dot);
        if(!aes_kind_from_ext(o.ext, &o.kind)) break;
        size_t nl = dot - base;
        if(nl == 0 || nl >= sizeof(o.name)) break;
        memcpy(o.name, base, nl);
        if(!aes_name_ok(o.name)) break;

        Storage* st = furi_record_open(RECORD_STORAGE);
        File* f = storage_file_alloc(st);
        if(storage_file_open(f, p, FSAM_READ, FSOM_OPEN_EXISTING)) {
            uint64_t sz = storage_file_size(f);
            if(sz > 0 && sz <= AES_MAX_FILE) {
                o.data = malloc(sz);
                if(o.data && storage_file_read(f, o.data, sz) == sz) o.data_len = sz;
            }
        }
        storage_file_close(f);
        storage_file_free(f);
        furi_record_close(RECORD_STORAGE);
        if(!o.data_len) break;

        char id[AES_ID_LEN + 1];
        ok = aes_store_put(&app->store, app->session.key, &o, id);
    } while(0);
    sov_object_wipe_free(&o);

    if(ok) {
        furi_string_set(app->import_path, path);
        app->pending = AesPendingDeleteOriginal;
        furi_string_free(path);
        scene_manager_next_scene(app->sm, AesSceneConfirm);
    } else {
        furi_string_free(path);
        show_msg(app, "Unsupported/too big");
        scene_manager_previous_scene(app->sm);
    }
    return true;
}

void aes_scene_import_on_exit(void* ctx) {
    popup_reset(((AesApp*)ctx)->popup);
}
