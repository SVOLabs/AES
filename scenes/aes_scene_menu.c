#include "../aes.h"

enum { MenuFiles, MenuImport, MenuSettings, MenuLock };

static void cb(void* ctx, uint32_t index) {
    AesApp* app = ctx;
    view_dispatcher_send_custom_event(app->vd, AesEventMenuBase + index);
}

void aes_scene_menu_on_enter(void* ctx) {
    AesApp* app = ctx;
    submenu_reset(app->submenu);
    submenu_set_header(app->submenu, "AES");
    submenu_add_item(app->submenu, "Files", MenuFiles, cb, app);
    submenu_add_item(app->submenu, "Encrypt a file", MenuImport, cb, app);
    submenu_add_item(app->submenu, "Settings", MenuSettings, cb, app);
    submenu_add_item(app->submenu, "Lock now", MenuLock, cb, app);
    view_dispatcher_switch_to_view(app->vd, AesViewSubmenu);
}

bool aes_scene_menu_on_event(void* ctx, SceneManagerEvent ev) {
    AesApp* app = ctx;
    if(ev.type != SceneManagerEventTypeCustom || ev.event < AesEventMenuBase) return false;
    uint32_t sel = ev.event - AesEventMenuBase;
    if(sel == MenuLock) {
        aes_lock_all(app);
        return true;
    }
    if(sel == MenuSettings) {
        scene_manager_next_scene(app->sm, AesSceneSettings);
        return true;
    }
    if(!app->session.unlocked) {   // Files / Encrypt need the key
        app->pending = AesPendingNone;
        scene_manager_set_scene_state(app->sm, AesSceneUnlock, sel);   // remember target
        scene_manager_next_scene(app->sm, AesSceneUnlock);
    } else {
        scene_manager_next_scene(app->sm, sel == MenuFiles ? AesSceneFiles : AesSceneImport);
    }
    return true;
}

void aes_scene_menu_on_exit(void* ctx) {
    submenu_reset(((AesApp*)ctx)->submenu);
}
