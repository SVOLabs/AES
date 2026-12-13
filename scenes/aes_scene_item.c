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
        /* STUB. Wire up here:
             SovObject o; aes_store_get(app->session.key, app->sel_id, &o);   // plaintext in RAM only
             feed o.data to your NFC/RFID/IR emulation worker (kind = o.kind)
             on Back: stop worker, sov_object_wipe_free(&o)
           Needs an NFC loader that accepts a RAM buffer instead of a path -- check your firmware's
           nfc_device / lfrfid APIs. Plaintext must never be written back to the SD card. */
        popup_reset(app->popup);
        popup_set_header(app->popup, "Emulate: not wired", 64, 20, AlignCenter, AlignCenter);
        popup_set_timeout(app->popup, 1500);
        popup_enable_timeout(app->popup);
        view_dispatcher_switch_to_view(app->vd, AesViewPopup);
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
