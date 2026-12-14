#include "../aes.h"
#include <stdio.h>

static void cb(void* ctx, uint32_t index) {
    AesApp* app = ctx;
    view_dispatcher_send_custom_event(app->vd, AesEventMenuBase + index);
}

void aes_scene_files_on_enter(void* ctx) {
    AesApp* app = ctx;
    submenu_reset(app->submenu);
    char hdr[24];
    snprintf(hdr, sizeof(hdr), "Files (%u)", (unsigned)app->store.count);
    submenu_set_header(app->submenu, hdr);
    for(size_t i = 0; i < app->store.count; i++)
        submenu_add_item(app->submenu, app->store.entries[i].name, i, cb, app);
    view_dispatcher_switch_to_view(app->vd, AesViewSubmenu);
}

bool aes_scene_files_on_event(void* ctx, SceneManagerEvent ev) {
    AesApp* app = ctx;
    if(ev.type != SceneManagerEventTypeCustom || ev.event < AesEventMenuBase) return false;
    size_t i = ev.event - AesEventMenuBase;
    if(i >= app->store.count) return false;
    strcpy(app->sel_id, app->store.entries[i].id);
    scene_manager_next_scene(app->sm, AesSceneItem);
    return true;
}

void aes_scene_files_on_exit(void* ctx) {
    submenu_reset(((AesApp*)ctx)->submenu);
}
