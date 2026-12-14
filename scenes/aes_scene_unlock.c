#include "../aes.h"

#define PIN_MIN_NEW 8   // minimum length when CREATING a PIN/passphrase

static uint8_t fails = 0;   // RAM only. A speed bump, NOT a security control (see SECURITY.md)
static uint8_t stage = 0;   // first run: 0 = first entry, 1 = confirmation
static bool retry = false;  // after a "PINs differ" message: re-ask instead of leaving

static void done_cb(void* ctx) {
    AesApp* app = ctx;
    view_dispatcher_send_custom_event(app->vd, AesEventPinDone);
}

static void show_pin(AesApp* app) {
    bool has_key = aes_store_has_key();
    text_input_reset(app->text);
    text_input_set_header_text(
        app->text, !has_key ? (stage ? "Confirm new PIN" : "New PIN (8+ chars)") : "Enter PIN");
    text_input_set_minimum_length(app->text, has_key ? 4 : PIN_MIN_NEW);   // 4 keeps older vaults unlockable
    text_input_set_result_callback(app->text, done_cb, app, app->pin, sizeof(app->pin), true);
    view_dispatcher_switch_to_view(app->vd, AesViewTextInput);
}

void aes_scene_unlock_on_enter(void* ctx) {
    AesApp* app = ctx;
    stage = 0;
    retry = false;
    /* Key file gone but encrypted data still there: do NOT create a new key (that would make
       every existing .sov permanently unreadable). Tell the user instead. */
    if(!aes_store_has_key() && aes_store_has_data()) {
        aes_show_message(app, "Key file missing", "Data is unrecoverable.\nClear apps_data/sov");
        return;
    }
    show_pin(app);
}

bool aes_scene_unlock_on_event(void* ctx, SceneManagerEvent ev) {
    AesApp* app = ctx;
    if(ev.type != SceneManagerEventTypeCustom) return false;

    if(ev.event == AesEventPopupDone) {
        if(retry) {
            retry = false;
            show_pin(app);
        } else {
            scene_manager_previous_scene(app->sm);
        }
        return true;
    }
    if(ev.event != AesEventPinDone) return false;

    bool first_run = !aes_store_has_key();
    if(first_run) {
        if(stage == 0) {   // remember the first entry, ask again
            memcpy(app->pin2, app->pin, sizeof(app->pin2));
            sov_secure_zero(app->pin, sizeof(app->pin));
            stage = 1;
            show_pin(app);
            return true;
        }
        size_t a = strnlen(app->pin, sizeof(app->pin)), b = strnlen(app->pin2, sizeof(app->pin2));
        bool same = (a == b) && sov_ct_equal(app->pin, app->pin2, a);
        sov_secure_zero(app->pin2, sizeof(app->pin2));
        if(!same) {
            sov_secure_zero(app->pin, sizeof(app->pin));
            stage = 0;
            retry = true;
            aes_show_message(app, "PINs differ", "Try again");
            return true;
        }
    }

    uint8_t key[SOV_KEY_LEN];
    bool ok = first_run ? aes_key_create(app->pin, key) : aes_key_unlock(app->pin, key);
    sov_secure_zero(app->pin, sizeof(app->pin));   // PIN buffer wiped either way

    if(!ok) {
        fails++;
        furi_delay_ms(1000UL * (fails > 5 ? 5 : fails));   // on top of the slow KDF
        aes_show_message(app, first_run ? "Key error" : "Wrong PIN", NULL);
        return true;   // popup done -> back to menu
    }
    fails = 0;
    aes_session_unlock(&app->session, key);
    bool idx_ok = aes_index_load(&app->store, key);
    /* Index unreadable/tampered but the key is right: every .sov carries its own authenticated
       name, so rebuild the index from them instead of locking the user out forever. */
    if(!idx_ok) idx_ok = aes_index_rebuild(&app->store, key);
    sov_secure_zero(key, sizeof(key));
    if(!idx_ok) {
        aes_lock_all(app);
        return true;
    }
    uint32_t target = scene_manager_get_scene_state(app->sm, AesSceneUnlock);
    scene_manager_previous_scene(app->sm);   // back to menu
    scene_manager_next_scene(app->sm, target == 0 ? AesSceneFiles : AesSceneImport);
    return true;
}

void aes_scene_unlock_on_exit(void* ctx) {
    AesApp* app = ctx;
    text_input_reset(app->text);
    popup_reset(app->popup);
    sov_secure_zero(app->pin, sizeof(app->pin));
    sov_secure_zero(app->pin2, sizeof(app->pin2));
    stage = 0;
    retry = false;
}
