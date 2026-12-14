#include "../aes.h"

enum { ItemEmulate, ItemRename, ItemExport, ItemDelete };

static void cb(void* ctx, uint32_t index) {
    AesApp* app = ctx;
    view_dispatcher_send_custom_event(app->vd, AesEventMenuBase + index);
}

void aes_scene_item_on_enter(void* ctx) {
    AesApp* app = ctx;
    AesEntry* e = aes_store_find(&app->store, app->sel_id);
    submenu_reset(app->submenu);
    submenu_set_header(app->submenu, e ? e->name : "?");
    submenu_add_item(app->submenu, "Emulate", ItemEmulate, cb, app);
    submenu_add_item(app->submenu, "Rename", ItemRename, cb, app);
    submenu_add_item(app->submenu, "Export (plaintext!)", ItemExport, cb, app);
    submenu_add_item(app->submenu, "Delete", ItemDelete, cb, app);
    view_dispatcher_switch_to_view(app->vd, AesViewSubmenu);
}

bool aes_scene_item_on_event(void* ctx, SceneManagerEvent ev) {
    AesApp* app = ctx;
    if(ev.type != SceneManagerEventTypeCustom || ev.event < AesEventMenuBase) return false;
    switch(ev.event - AesEventMenuBase) {
    case ItemEmulate: {
        AesEntry* e = aes_store_find(&app->store, app->sel_id);
        if(!e) return true;
        if(e->kind == SovKindRfid) {   // fully in RAM, nothing touches the SD card
            scene_manager_next_scene(app->sm, AesSceneEmulate);
        } else {                       // NFC / IR / Picopass: temp file + stock app (see docs/EMULATION.md)
            app->pending = AesPendingEmuTemp;
            scene_manager_next_scene(app->sm, AesSceneConfirm);
        }
        return true;
    }
    case ItemRename:
        scene_manager_next_scene(app->sm, AesSceneRename);
        return true;
    case ItemExport:
        app->pending = AesPendingExport;
        scene_manager_next_scene(app->sm, AesSceneConfirm);
        return true;
    case ItemDelete:
        app->pending = AesPendingDelete;
        scene_manager_next_scene(app->sm, AesSceneConfirm);
        return true;
    }
    return false;
}

void aes_scene_item_on_exit(void* ctx) {
    submenu_reset(((AesApp*)ctx)->submenu);
}
