#include "aes.h"
#include <input/input.h>

void aes_lock_all(AesApp* app) {
    aes_session_lock(&app->session);          // zeroizes key, stops timer
    aes_store_clear(&app->store);             // drops decrypted index
    sov_secure_zero(app->pin, sizeof(app->pin));
    sov_secure_zero(app->pin2, sizeof(app->pin2));
    sov_secure_zero(app->name, sizeof(app->name));
    sov_secure_zero(app->sel_id, sizeof(app->sel_id));
    furi_string_reset(app->import_path);
    app->pending = AesPendingNone;
    scene_manager_search_and_switch_to_another_scene(app->sm, AesSceneMenu);
}

static void popup_done_cb(void* ctx) {
    AesApp* app = ctx;
    view_dispatcher_send_custom_event(app->vd, AesEventPopupDone);
}

void aes_show_message(AesApp* app, const char* header, const char* text) {
    popup_reset(app->popup);
    popup_set_header(app->popup, header, 64, text ? 14 : 28, AlignCenter, AlignCenter);
    if(text) popup_set_text(app->popup, text, 64, 38, AlignCenter, AlignCenter);
    popup_set_callback(app->popup, popup_done_cb);
    popup_set_context(app->popup, app);
    popup_set_timeout(app->popup, 2000);
    popup_enable_timeout(app->popup);
    view_dispatcher_switch_to_view(app->vd, AesViewPopup);
}

static void idle_cb(void* ctx) {
    AesApp* app = ctx;
    view_dispatcher_send_custom_event(app->vd, AesEventLock);
}

static void input_cb(const void* msg, void* ctx) {
    UNUSED(msg);
    aes_session_touch(&((AesApp*)ctx)->session);   // any button press resets idle timer
}

static bool custom_cb(void* ctx, uint32_t ev) {
    AesApp* app = ctx;
    if(ev == AesEventLock) {
        aes_lock_all(app);
        return true;
    }
    return scene_manager_handle_custom_event(app->sm, ev);
}

static bool back_cb(void* ctx) {
    return scene_manager_handle_back_event(((AesApp*)ctx)->sm);
}

int32_t sov_app(void* p) {
    UNUSED(p);
    AesApp* app = malloc(sizeof(AesApp));
    memset(app, 0, sizeof(AesApp));
    app->import_path = furi_string_alloc();

    app->vd = view_dispatcher_alloc();
    app->sm = scene_manager_alloc(&aes_scene_handlers, app);
    view_dispatcher_set_event_callback_context(app->vd, app);
    view_dispatcher_set_custom_event_callback(app->vd, custom_cb);
    view_dispatcher_set_navigation_event_callback(app->vd, back_cb);

    app->submenu = submenu_alloc();
    app->text = text_input_alloc();
    app->popup = popup_alloc();
    app->dialog = dialog_ex_alloc();
    view_dispatcher_add_view(app->vd, AesViewSubmenu, submenu_get_view(app->submenu));
    view_dispatcher_add_view(app->vd, AesViewTextInput, text_input_get_view(app->text));
    view_dispatcher_add_view(app->vd, AesViewPopup, popup_get_view(app->popup));
    view_dispatcher_add_view(app->vd, AesViewDialog, dialog_ex_get_view(app->dialog));

    aes_session_init(&app->session, idle_cb, app);
    app->input_events = furi_record_open(RECORD_INPUT_EVENTS);
    app->input_sub = furi_pubsub_subscribe(app->input_events, input_cb, app);

    aes_store_init();
    app->gui = furi_record_open(RECORD_GUI);
    view_dispatcher_attach_to_gui(app->vd, app->gui, ViewDispatcherTypeFullscreen);
    scene_manager_next_scene(app->sm, AesSceneMenu);
    view_dispatcher_run(app->vd);

    // exit path == manual lock: wipe everything
    aes_session_lock(&app->session);
    aes_store_clear(&app->store);
    sov_secure_zero(app->pin, sizeof(app->pin));
    sov_secure_zero(app->pin2, sizeof(app->pin2));
    sov_secure_zero(app->name, sizeof(app->name));

    furi_pubsub_unsubscribe(app->input_events, app->input_sub);
    furi_record_close(RECORD_INPUT_EVENTS);
    furi_record_close(RECORD_GUI);
    view_dispatcher_remove_view(app->vd, AesViewSubmenu);
    view_dispatcher_remove_view(app->vd, AesViewTextInput);
    view_dispatcher_remove_view(app->vd, AesViewPopup);
    view_dispatcher_remove_view(app->vd, AesViewDialog);
    submenu_free(app->submenu);
    text_input_free(app->text);
    popup_free(app->popup);
    dialog_ex_free(app->dialog);
    scene_manager_free(app->sm);
    view_dispatcher_free(app->vd);
    aes_session_free(&app->session);
    furi_string_free(app->import_path);
    free(app);
    return 0;
}
