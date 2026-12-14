/*
 * Emulate a stored entry.
 *
 *  - LF-RFID (.rfid): decrypted into RAM, parsed from an in-memory FlipperFormat and handed to
 *    the LF-RFID worker. Plaintext is NEVER written to the SD card.
 *  - NFC / IR / Picopass: see aes_emulate_via_temp() below (temp file + stock app).
 *    docs/EMULATION.md explains how to move NFC to a RAM-only path once your firmware allows it.
 *
 * !! Written against the firmware headers from memory, NOT compiled against a real SDK.
 * !! Lines marked [VERIFY] are the ones most likely to need a rename for your firmware.
 */
#include "../aes.h"
#include <flipper_format/flipper_format.h>
#include <toolbox/stream/stream.h>
#include <toolbox/protocols/protocol_dict.h>
#include <lfrfid/lfrfid_worker.h>                 // [VERIFY] include path
#include <lfrfid/protocols/lfrfid_protocols.h>    // [VERIFY] include path
#include <loader/loader.h>
#include <flipper_format/flipper_format.h>
#include <flipper_format/flipper_format_i.h>
#include <toolbox/stream/stream.h>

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
    FlipperFormat* ff = flipper_format_string_alloc();
    FuriString* type = furi_string_alloc();
    uint8_t* data = NULL;
    size_t sz = 0;

    e->dict = protocol_dict_alloc(lfrfid_protocols, LFRFIDProtocolMax);
    do {
        Stream* st = flipper_format_get_raw_stream(ff);
        stream_clean(st);
        if(stream_write(st, e->obj.data, e->obj.data_len) != e->obj.data_len) break;
        stream_rewind(st);

        // .rfid files:  Key type: EM4100   /   Data: 12 34 56 78 9A
        if(!flipper_format_read_string(ff, "Key type", type)) break;
        ProtocolId p = protocol_dict_get_protocol_by_name(e->dict, furi_string_get_cstr(type));
        if(p == PROTOCOL_NO) break;
        sz = protocol_dict_get_data_size(e->dict, p);
        if(sz == 0 || sz > 64) break;
        data = malloc(sz);
        if(!data || !flipper_format_read_hex(ff, "Data", data, sz)) break;
        protocol_dict_set_data(e->dict, p, data, sz);

        e->worker = lfrfid_worker_alloc(e->dict);
        lfrfid_worker_start_thread(e->worker);
        lfrfid_worker_emulate_start(e->worker, (LFRFIDProtocol)p);
        ok = true;
    } while(0);

    if(data) {
        sov_secure_zero(data, sz);
        free(data);
    }
    furi_string_free(type);
    flipper_format_free(ff);   // frees the RAM copy of the file text
    if(!ok) rfid_stop(e);
    return ok;
}

void aes_scene_emulate_on_enter(void* ctx) {
    AesApp* app = ctx;
    emu = malloc(sizeof(EmuState));
    memset(emu, 0, sizeof(EmuState));

    if(!aes_store_get(app->session.key, app->sel_id, &emu->obj)) {
        aes_show_message(app, "Open failed", NULL);
        return;
    }
    aes_session_hold(&app->session, true);   // no auto-lock while emulating

    if(emu->obj.kind != SovKindRfid || !rfid_start(emu)) {
        aes_show_message(app, "Not supported", NULL);
        return;
    }
    emu->running = true;
    popup_reset(app->popup);
    popup_set_header(app->popup, "Emulating", 64, 14, AlignCenter, AlignCenter);
    popup_set_text(app->popup, emu->obj.name, 64, 36, AlignCenter, AlignCenter);
    popup_disable_timeout(app->popup);
    view_dispatcher_switch_to_view(app->vd, AesViewPopup);
}

bool aes_scene_emulate_on_event(void* ctx, SceneManagerEvent ev) {
    AesApp* app = ctx;
    if(ev.type == SceneManagerEventTypeCustom && ev.event == AesEventPopupDone) {
        scene_manager_previous_scene(app->sm);
        return true;
    }
    return false;   // Back -> previous scene -> on_exit stops everything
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

/* ---- NFC / IR / Picopass: decrypt to AES_TMP_DIR, queue the stock app, exit AES ----------- */
bool aes_emulate_via_temp(AesApp* app) {
    AesEntry* e = aes_store_find(&app->store, app->sel_id);
    if(!e) return false;

    const char* target = e->kind == SovKindNfc      ? "NFC" :
                         e->kind == SovKindIr       ? "Infrared" :
                         e->kind == SovKindPicopass ? "Picopass" :   // [VERIFY] app name / .fap path
                                                      NULL;
    if(!target) return false;

    char path[128];
    if(!aes_store_export_temp(app->session.key, app->sel_id, path, sizeof(path))) return false;

    Loader* loader = furi_record_open(RECORD_LOADER);
    loader_start_detached_with_gui_error(loader, target, path);   // [VERIFY] name/signature
    furi_record_close(RECORD_LOADER);

    view_dispatcher_stop(app->vd);   // leave AES so the stock app can start; exit wipes the key
    return true;
}
