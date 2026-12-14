#include "../aes.h"

static void done_cb(void* ctx) {
    AesApp* app = ctx;
    view_dispatcher_send_custom_event(app->vd, AesEventNameDone);
}

void aes_scene_rename_on_enter(void* ctx) {
    AesApp* app = ctx;
    AesEntry* e = aes_store_find(&app->store, app->sel_id);
    strncpy(app->name, e ? e->name : "", sizeof(app->name) - 1);
    text_input_reset(app->text);
    text_input_set_header_text(app->text, "New name");
    text_input_set_result_callback(app->text, done_cb, app, app->name, sizeof(app->name), false);
    view_dispatcher_switch_to_view(app->vd, AesViewTextInput);
}

bool aes_scene_rename_on_event(void* ctx, SceneManagerEvent ev) {
    AesApp* app = ctx;
    if(ev.type != SceneManagerEventTypeCustom || ev.event != AesEventNameDone) return false;
    aes_store_rename(&app->store, app->session.key, app->sel_id, app->name);  // index only
    scene_manager_search_and_switch_to_previous_scene(app->sm, AesSceneFiles);
    return true;
}

void aes_scene_rename_on_exit(void* ctx) {
    text_input_reset(((AesApp*)ctx)->text);
}
