/*
 * Emulate a stored entry.
 *
 * LF-RFID is decrypted and parsed directly in RAM.
 * Plaintext is NEVER written to the SD card for RFID emulation.
 *
 * NFC / IR / Picopass use the temporary-file method.
 */
#include "../aes.h"
#include <toolbox/protocols/protocol_dict.h>
#include <lfrfid/lfrfid_worker.h>
#include <lfrfid/protocols/lfrfid_protocols.h>
#include <loader/loader.h>

/* Read a field from decrypted RFID text without FlipperFormat/Stream. */
static bool rfid_get_field(
    const uint8_t* text,
    size_t text_len,
    const char* field,
    char* out,
    size_t out_size) {

    if(!text || !field || !out || out_size == 0) return false;

    size_t field_len = strlen(field);
    size_t pos = 0;

    while(pos < text_len) {
        size_t line_start = pos;

        while(pos < text_len &&
              text[pos] != '\n' &&
              text[pos] != '\r') {
            pos++;
        }

        size_t line_end = pos;

        while(pos < text_len &&
              (text[pos] == '\n' || text[pos] == '\r')) {
            pos++;
        }

        if(line_end - line_start > field_len &&
           memcmp(text + line_start, field, field_len) == 0 &&
           text[line_start + field_len] == ':') {

            size_t value = line_start + field_len + 1;

            while(value < line_end &&
                  (text[value] == ' ' || text[value] == '\t')) {
                value++;
            }

            size_t value_end = line_end;

            while(value_end > value &&
                  (text[value_end - 1] == ' ' ||
                   text[value_end - 1] == '\t')) {
                value_end--;
            }

            size_t value_len = value_end - value;

            if(value_len == 0 || value_len >= out_size) return false;

            memcpy(out, text + value, value_len);
            out[value_len] = '\0';

            return true;
        }
    }

    return false;
}

static int rfid_hex_nibble(char c) {
    if(c >= '0' && c <= '9') return c - '0';
    if(c >= 'a' && c <= 'f') return c - 'a' + 10;
    if(c >= 'A' && c <= 'F') return c - 'A' + 10;

    return -1;
}

static bool rfid_parse_hex(
    const char* hex,
    uint8_t* out,
    size_t out_len) {

    if(!hex || !out) return false;

    size_t produced = 0;
    int high = -1;

    for(const char* p = hex; *p; p++) {
        if(*p == ' ' || *p == '\t') continue;

        int nibble = rfid_hex_nibble(*p);

        if(nibble < 0) return false;

        if(high < 0) {
            high = nibble;
        } else {
            if(produced >= out_len) return false;

            out[produced++] =
                (uint8_t)((high << 4) | nibble);

            high = -1;
        }
    }

    return high < 0 && produced == out_len;
}

typedef struct {
    SovObject obj;
    ProtocolDict* dict;
    LFRFIDWorker* worker;
    bool running;
} EmuState;

static EmuState* emu = NULL;

static void rfid_stop(EmuState* e) {
    if(e->worker) {
        lfrfid_worker_stop(e->worker);
        lfrfid_worker_stop_thread(e->worker);
        lfrfid_worker_free(e->worker);
        e->worker = NULL;
    }

    if(e->dict) {
        protocol_dict_free(e->dict);
        e->dict = NULL;
    }

    e->running = false;
}

static bool rfid_start(EmuState* e) {
    bool ok = false;

    char type_name[64];
    char hex_data[256];

    uint8_t* data = NULL;
    size_t sz = 0;

    e->dict = protocol_dict_alloc(
        lfrfid_protocols,
        LFRFIDProtocolMax);

    do {
        if(!rfid_get_field(
               e->obj.data,
               e->obj.data_len,
               "Key type",
               type_name,
               sizeof(type_name))) {
            break;
        }

        if(!rfid_get_field(
               e->obj.data,
               e->obj.data_len,
               "Data",
               hex_data,
               sizeof(hex_data))) {
            break;
        }

        ProtocolId p =
            protocol_dict_get_protocol_by_name(e->dict, type_name);

        if(p == PROTOCOL_NO) break;

        sz = protocol_dict_get_data_size(e->dict, p);

        if(sz == 0 || sz > 64) break;

        data = malloc(sz);

        if(!data || !rfid_parse_hex(hex_data, data, sz)) {
            break;
        }

        protocol_dict_set_data(e->dict, p, data, sz);

        e->worker = lfrfid_worker_alloc(e->dict);

        if(!e->worker) break;

        lfrfid_worker_start_thread(e->worker);

        lfrfid_worker_emulate_start(
            e->worker,
            (LFRFIDProtocol)p);

        ok = true;

    } while(0);

    if(data) {
        sov_secure_zero(data, sz);
        free(data);
    }

    if(!ok) rfid_stop(e);

    return ok;
}

void aes_scene_emulate_on_enter(void* ctx) {
    AesApp* app = ctx;

    emu = malloc(sizeof(EmuState));

    memset(emu, 0, sizeof(EmuState));

    if(!aes_store_get(
           app->session.key,
           app->sel_id,
           &emu->obj)) {
        aes_show_message(app, "Open failed", NULL);
        return;
    }

    aes_session_hold(&app->session, true);

    if(emu->obj.kind != SovKindRfid || !rfid_start(emu)) {
        aes_show_message(app, "Not supported", NULL);
        return;
    }

    emu->running = true;

    popup_reset(app->popup);

    popup_set_header(
        app->popup,
        "Emulating",
        64,
        14,
        AlignCenter,
        AlignCenter);

    popup_set_text(
        app->popup,
        emu->obj.name,
        64,
        36,
        AlignCenter,
        AlignCenter);

    popup_disable_timeout(app->popup);

    view_dispatcher_switch_to_view(
        app->vd,
        AesViewPopup);
}

bool aes_scene_emulate_on_event(void* ctx, SceneManagerEvent ev) {
    AesApp* app = ctx;

    if(ev.type == SceneManagerEventTypeCustom &&
       ev.event == AesEventPopupDone) {
        scene_manager_previous_scene(app->sm);
        return true;
    }

    return false;
}

void aes_scene_emulate_on_exit(void* ctx) {
    AesApp* app = ctx;

    if(emu) {
        rfid_stop(emu);
        sov_object_wipe_free(&emu->obj);
        free(emu);
        emu = NULL;
    }

    popup_reset(app->popup);

    aes_session_hold(&app->session, false);
}

/* NFC / IR / Picopass: decrypt to AES_TMP_DIR and launch stock app. */
bool aes_emulate_via_temp(AesApp* app) {
    AesEntry* e =
        aes_store_find(&app->store, app->sel_id);

    if(!e) return false;

    const char* target =
        e->kind == SovKindNfc ? "NFC" :
        e->kind == SovKindIr ? "Infrared" :
        e->kind == SovKindPicopass ? "Picopass" :
        NULL;

    if(!target) return false;

    char path[128];

    if(!aes_store_export_temp(
           app->session.key,
           app->sel_id,
           path,
           sizeof(path))) {
        return false;
    }

    Loader* loader = furi_record_open(RECORD_LOADER);

    loader_start_detached_with_gui_error(
        loader,
        target,
        path);

    furi_record_close(RECORD_LOADER);

    view_dispatcher_stop(app->vd);

    return true;
}
