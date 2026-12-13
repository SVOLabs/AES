
#include "../aes.h"

static uint8_t fails = 0;

static void done_cb(void* ctx) {
    AesApp* app = ctx;
    view_dispatcher_send_custom_event(app->vd, AesEventPinDone);
}

void aes_scene_unlock_on_enter(void* ctx) {
    AesApp* app = ctx;

    text_input_reset(app->text);

    text_input_set_header_text(
        app->text,
        aes_store_has_key() ? "Enter PIN" : "Set a new PIN"
    );

    /* Preserve the ability to unlock older 4-character vaults. */
    text_input_set_minimum_length(
        app->text,
        aes_store_has_key() ? 4 : 8
    );

    text_input_set_result_callback(
        app->text,
        done_cb,
        app,
        app->pin,
        sizeof(app->pin),
        true
    );

    view_dispatcher_switch_to_view(app->vd, AesViewTextInput);
}

bool aes_scene_unlock_on_event(void* ctx, SceneManagerEvent ev) {
    AesApp* app = ctx;

    if(ev.type != SceneManagerEventTypeCustom ||
       ev.event != AesEventPinDone) {
        return false;
    }

    uint8_t key[SOV_KEY_LEN];

    bool first_run = !aes_store_has_key();

    bool ok = first_run ?
        aes_key_create(app->pin, key) :
        aes_key_unlock(app->pin, key);

    sov_secure_zero(app->pin, sizeof(app->pin));

    if(!ok) {
        fails++;

        furi_delay_ms(1000UL * (fails > 5 ? 5 : fails));

        popup_reset(app->popup);
        popup_set_header(
            app->popup,
            "Wrong PIN",
            64,
            20,
            AlignCenter,
            AlignCenter
        );

        popup_set_timeout(app->popup, 1500);
        popup_enable_timeout(app->popup);

        view_dispatcher_switch_to_view(app->vd, AesViewPopup);
        scene_manager_previous_scene(app->sm);

        return true;
    }

    fails = 0;

    aes_session_unlock(&app->session, key);

    bool idx_ok = aes_index_load(&app->store, key);

    sov_secure_zero(key, sizeof(key));

    if(!idx_ok) {
        aes_lock_all(app);
        return true;
    }

    uint32_t target =
        scene_manager_get_scene_state(app->sm, AesSceneUnlock);

    scene_manager_previous_scene(app->sm);

    scene_manager_next_scene(
        app->sm,
        target == 0 ? AesSceneFiles : AesSceneImport
    );

    return true;
}

void aes_scene_unlock_on_exit(void* ctx) {
    AesApp* app = ctx;

    text_input_reset(app->text);
    sov_secure_zero(app->pin, sizeof(app->pin));
}
