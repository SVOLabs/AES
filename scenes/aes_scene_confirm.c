#include "../aes.h"

static void result_cb(DialogExResult r, void* ctx) {
    AesApp* app = ctx;
    view_dispatcher_send_custom_event(app->vd, r == DialogExResultRight ? AesEventYes : AesEventNo);
}

void aes_scene_confirm_on_enter(void* ctx) {
    AesApp* app = ctx;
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
        dialog_ex_set_text(app->dialog, "Delete the plaintext\noriginal now?", 64, 32, AlignCenter, AlignCenter);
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
    if(ev.event == AesEventYes) {
        const uint8_t* key = app->session.key;
        if(app->pending == AesPendingDelete) {
            aes_store_remove(&app->store, key, app->sel_id);
            app->pending = AesPendingNone;
            scene_manager_search_and_switch_to_previous_scene(app->sm, AesSceneFiles);
            return true;
        } else if(app->pending == AesPendingExport) {
            aes_store_export(key, app->sel_id);
        } else if(app->pending == AesPendingDeleteOriginal) {
            Storage* st = furi_record_open(RECORD_STORAGE);
            storage_common_remove(st, furi_string_get_cstr(app->import_path));
            furi_record_close(RECORD_STORAGE);
            // TODO: best-effort overwrite with random bytes before remove (not guaranteed on flash)
        }
    }
    app->pending = AesPendingNone;
    scene_manager_previous_scene(app->sm);
    return true;
}

void aes_scene_confirm_on_exit(void* ctx) {
    dialog_ex_reset(((AesApp*)ctx)->dialog);
}
