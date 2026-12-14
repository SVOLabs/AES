#include "../aes.h"

static bool msg_shown = false;   // true while a result popup is up

static void result_cb(DialogExResult r, void* ctx) {
    AesApp* app = ctx;
    view_dispatcher_send_custom_event(app->vd, r == DialogExResultRight ? AesEventYes : AesEventNo);
}

void aes_scene_confirm_on_enter(void* ctx) {
    AesApp* app = ctx;
    msg_shown = false;
    dialog_ex_reset(app->dialog);
    switch(app->pending) {
    case AesPendingDelete:
        dialog_ex_set_header(app->dialog, "Delete this file?", 64, 12, AlignCenter, AlignCenter);
        break;
    case AesPendingExport:
        dialog_ex_set_header(app->dialog, "Export PLAINTEXT?", 64, 8, AlignCenter, AlignCenter);
        dialog_ex_set_text(app->dialog, "Writes the original file\nback to the SD card.", 64, 32, AlignCenter, AlignCenter);
        break;
    case AesPendingDeleteOriginal:
        dialog_ex_set_header(app->dialog, "Encrypted OK", 64, 8, AlignCenter, AlignCenter);
        dialog_ex_set_text(app->dialog, "Wipe + delete the\nplaintext original?", 64, 32, AlignCenter, AlignCenter);
        break;
    case AesPendingEmuTemp:
        dialog_ex_set_header(app->dialog, "Needs temp file", 64, 8, AlignCenter, AlignCenter);
        dialog_ex_set_text(app->dialog, "Plaintext sits on the SD\nuntil AES opens again.", 64, 32, AlignCenter, AlignCenter);
        break;
    default:
        break;
    }
    dialog_ex_set_left_button_text(app->dialog, "No");
    dialog_ex_set_right_button_text(app->dialog, "Yes");
    dialog_ex_set_result_callback(app->dialog, result_cb);
    dialog_ex_set_context(app->dialog, app);
    view_dispatcher_switch_to_view(app->vd, AesViewDialog);
}

bool aes_scene_confirm_on_event(void* ctx, SceneManagerEvent ev) {
    AesApp* app = ctx;
    if(ev.type != SceneManagerEventTypeCustom) return false;

    if(ev.event == AesEventPopupDone && msg_shown) {   // result popup finished
        msg_shown = false;
        scene_manager_previous_scene(app->sm);
        return true;
    }

    if(ev.event == AesEventNo) {
        AesPending p = app->pending;
        app->pending = AesPendingNone;
        if(p == AesPendingDeleteOriginal)   // import finished -> main menu
            scene_manager_search_and_switch_to_previous_scene(app->sm, AesSceneMenu);
        else
            scene_manager_previous_scene(app->sm);
        return true;
    }

    if(ev.event == AesEventYes) {
        const uint8_t* key = app->session.key;
        AesPending p = app->pending;
        app->pending = AesPendingNone;
        switch(p) {
        case AesPendingDelete:
            aes_store_remove(&app->store, key, app->sel_id);
            scene_manager_search_and_switch_to_previous_scene(app->sm, AesSceneFiles);
            return true;
        case AesPendingExport: {
            bool ok = aes_store_export(key, app->sel_id);
            msg_shown = true;
            aes_show_message(app, ok ? "Exported" : "Export failed", ok ? "Existing files kept" : NULL);
            return true;
        }
        case AesPendingDeleteOriginal:
            aes_secure_remove(furi_string_get_cstr(app->import_path));
            furi_string_reset(app->import_path);
            scene_manager_search_and_switch_to_previous_scene(app->sm, AesSceneMenu);
            return true;
        case AesPendingEmuTemp:
            if(!aes_emulate_via_temp(app)) {   // on success the app is exiting
                msg_shown = true;
                aes_show_message(app, "Could not start", NULL);
            }
            return true;
        default:
            break;
        }
    }
    scene_manager_previous_scene(app->sm);
    return true;
}

void aes_scene_confirm_on_exit(void* ctx) {
    AesApp* app = ctx;
    dialog_ex_reset(app->dialog);
    popup_reset(app->popup);
    msg_shown = false;
}
