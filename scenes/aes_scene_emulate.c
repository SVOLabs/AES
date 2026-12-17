/*
 * Emulate a stored entry. RFID, IR and Picopass are parsed from RAM.
 * NFC uses a random temp dir that is wiped as soon as the file is loaded.
 */
#include "../aes.h"
#include <toolbox/protocols/protocol_dict.h>
#include <lfrfid/lfrfid_worker.h>
#include <lfrfid/protocols/lfrfid_protocols.h>
#include <nfc/nfc_device.h>
#include <nfc/nfc_listener.h>
#include <flipper_format/flipper_format.h>
#include <toolbox/stream/stream.h>
#include <infrared.h>
#include <infrared_transmit.h>
#include <picopass_listener.h>

/* Present in SDK 1.5.1 implementation, but omitted from its public header. */
extern Stream* flipper_format_get_raw_stream(FlipperFormat* flipper_format);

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
    Nfc* nfc;
    NfcDevice* dev;
    NfcListener* listener;
    PicopassListener* pico;
    FlipperFormat* ir;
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

/* Parse the decrypted text straight from RAM. */
static FlipperFormat* ram_ff(const SovObject* o) {
    FlipperFormat* ff = flipper_format_string_alloc();
    Stream* st = flipper_format_get_raw_stream(ff);
    stream_write(st, o->data, o->data_len);
    stream_rewind(st);
    return ff;
}

/* nfc_device_load() needs a path: write, load, wipe immediately. */
static bool aes_nfc_start(AesApp* app, EmuState* e) {
    char path[160];
    if(!aes_store_export_temp(app->session.key, app->sel_id, path, sizeof(path))) return false;
    e->dev = nfc_device_alloc();
    bool loaded = nfc_device_load(e->dev, path);
    aes_secure_remove(path);
    *strrchr(path, '/') = '\0';
    Storage* st = furi_record_open(RECORD_STORAGE);
    storage_common_remove(st, path);
    furi_record_close(RECORD_STORAGE);
    if(!loaded) return false;

    NfcProtocol p = nfc_device_get_protocol(e->dev);
    /* nfc_listener_alloc() crashes on protocols the firmware can't emulate */
    if(p != NfcProtocolIso14443_3a && p != NfcProtocolIso14443_4a &&
       p != NfcProtocolIso15693_3 && p != NfcProtocolFelica && p != NfcProtocolMfUltralight &&
       p != NfcProtocolMfClassic && p != NfcProtocolSlix)
        return false;
    e->nfc = nfc_alloc();
    e->listener = nfc_listener_alloc(e->nfc, p, nfc_device_get_data(e->dev, p));
    nfc_listener_start(e->listener, NULL, NULL);
    return true;
}

static NfcCommand pico_cb(PicopassListenerEvent event, void* context) {
    UNUSED(event);
    UNUSED(context);
    return NfcCommandContinue;
}

static bool pico_start(EmuState* e) {
    PicopassDeviceData* d = malloc(sizeof(PicopassDeviceData));
    memset(d, 0, sizeof(PicopassDeviceData));
    FlipperFormat* ff = ram_ff(&e->obj);
    FuriString* s = furi_string_alloc();
    uint32_t ver = 0;
    bool ok = flipper_format_read_header(ff, s, &ver) && ver == 1 &&
              furi_string_equal_str(s, "Flipper Picopass device");
    size_t limit = 6;
    for(size_t i = 0; ok && i < limit; i++) {
        char key[12];
        snprintf(key, sizeof(key), "Block %u", (unsigned)i);
        ok = flipper_format_read_string(ff, key, s);
        if(!ok) break;
        /* "??" blocks stay zero and invalid */
        d->card_data[i].valid = rfid_parse_hex(furi_string_get_cstr(s), d->card_data[i].data, 8);
        if(!d->card_data[i].valid) memset(d->card_data[i].data, 0, 8);
        if(i == 1) {
            limit = d->card_data[1].data[0];
            if(limit > PICOPASS_MAX_APP_LIMIT) limit = PICOPASS_MAX_APP_LIMIT;
            if(limit < 6) limit = 6;
        }
    }
    furi_string_free(s);
    flipper_format_free(ff);
    if(ok) {
        e->nfc = nfc_alloc();
        e->pico = picopass_listener_alloc(e->nfc, d); // takes its own copy
        picopass_listener_start(e->pico, pico_cb, NULL);
    }
    sov_secure_zero(d, sizeof(PicopassDeviceData));
    free(d);
    return ok;
}

static void ir_cb(void* ctx, uint32_t index) {
    AesApp* app = ctx;
    view_dispatcher_send_custom_event(app->vd, AesEventMenuBase + index);
}

/* List the buttons in the .ir file; OK sends the highlighted one. */
static bool ir_start(AesApp* app, EmuState* e) {
    e->ir = ram_ff(&e->obj);
    FuriString* s = furi_string_alloc();
    submenu_reset(app->submenu);
    submenu_set_header(app->submenu, "OK = send");
    uint32_t n = 0;
    while(n < 64 && flipper_format_read_string(e->ir, "name", s)) {
        submenu_add_item(app->submenu, furi_string_get_cstr(s), n++, ir_cb, app);
    }
    furi_string_free(s);
    return n > 0;
}

static void ir_send(EmuState* e, uint32_t index) {
    FuriString* s = furi_string_alloc();
    flipper_format_rewind(e->ir);
    bool ok = true;
    for(uint32_t i = 0; ok && i <= index; i++) ok = flipper_format_read_string(e->ir, "name", s);
    if(ok && flipper_format_read_string(e->ir, "type", s)) {
        if(furi_string_equal_str(s, "parsed")) {
            InfraredMessage m = {0};
            if(flipper_format_read_string(e->ir, "protocol", s)) {
                m.protocol = infrared_get_protocol_by_name(furi_string_get_cstr(s));
                if(infrared_is_protocol_valid(m.protocol) &&
                   flipper_format_read_hex(e->ir, "address", (uint8_t*)&m.address, 4) &&
                   flipper_format_read_hex(e->ir, "command", (uint8_t*)&m.command, 4)) {
                    infrared_send(&m, infrared_get_protocol_min_repeat_count(m.protocol));
                }
            }
        } else {
            uint32_t freq = 0, count = 0;
            float duty = 0;
            if(flipper_format_read_uint32(e->ir, "frequency", &freq, 1) &&
               flipper_format_read_float(e->ir, "duty_cycle", &duty, 1) &&
               flipper_format_get_value_count(e->ir, "data", &count) && count > 0 &&
               count <= 1024 && freq >= 10000 && freq <= 56000 && duty > 0 && duty <= 1) {
                uint32_t* t = malloc(count * sizeof(uint32_t));
                if(flipper_format_read_uint32(e->ir, "data", t, count))
                    infrared_send_raw_ext(t, count, true, freq, duty);
                free(t);
            }
        }
    }
    furi_string_free(s);
}

void aes_scene_emulate_on_enter(void* ctx) {
    AesApp* app = ctx;
    emu = malloc(sizeof(EmuState));
    memset(emu, 0, sizeof(EmuState));

    if(!aes_store_get(app->session.key, app->sel_id, &emu->obj)) {
        aes_show_message(app, "Open failed", NULL);
        return;
    }
    aes_session_hold(&app->session, true);

    bool ok = false;
    switch(emu->obj.kind) {
    case SovKindRfid: ok = rfid_start(emu); break;
    case SovKindNfc: ok = aes_nfc_start(app, emu); break;
    case SovKindPicopass: ok = pico_start(emu); break;
    case SovKindIr: ok = ir_start(app, emu); break;
    default: break;
    }
    if(!ok) {
        aes_show_message(app, "Not supported", NULL);
        return;
    }
    if(emu->obj.kind == SovKindIr) {
        view_dispatcher_switch_to_view(app->vd, AesViewSubmenu);
        return;
    }
    popup_reset(app->popup);
    popup_set_header(app->popup, "Emulating", 64, 14, AlignCenter, AlignCenter);
    popup_set_text(app->popup, emu->obj.name, 64, 36, AlignCenter, AlignCenter);
    popup_disable_timeout(app->popup);
    view_dispatcher_switch_to_view(app->vd, AesViewPopup);
}

bool aes_scene_emulate_on_event(void* ctx, SceneManagerEvent ev) {
    AesApp* app = ctx;
    if(ev.type != SceneManagerEventTypeCustom) return false;
    if(ev.event == AesEventPopupDone) {
        scene_manager_previous_scene(app->sm);
        return true;
    }
    if(emu && emu->ir && ev.event >= AesEventMenuBase) {
        ir_send(emu, ev.event - AesEventMenuBase);
        return true;
    }
    return false;
}

void aes_scene_emulate_on_exit(void* ctx) {
    AesApp* app = ctx;
    if(emu) {
        rfid_stop(emu);
        if(emu->listener) {
            nfc_listener_stop(emu->listener);
            nfc_listener_free(emu->listener);
        }
        if(emu->pico) {
            picopass_listener_stop(emu->pico);
            picopass_listener_free(emu->pico);
        }
        if(emu->nfc) nfc_free(emu->nfc);
        if(emu->dev) nfc_device_free(emu->dev);
        if(emu->ir) flipper_format_free(emu->ir);
        sov_object_wipe_free(&emu->obj);
        free(emu);
        emu = NULL;
    }
    popup_reset(app->popup);
    submenu_reset(app->submenu);
    aes_session_hold(&app->session, false);
}
