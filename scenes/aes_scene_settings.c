#include "../aes.h"

enum { SetLock, SetTimeout };
static const uint32_t timeouts[] = {30000, 120000, 300000};
static const char* labels[] = {"Auto-lock: 30 s", "Auto-lock: 2 min", "Auto-lock: 5 min"};

static void cb(void* ctx, uint32_t index) {
    AesApp* app = ctx;
    view_dispatcher_send_custom_event(app->vd, AesEventMenuBase + index);
}

static size_t cur(AesApp* app) {
    for(size_t i = 0; i < 3; i++)
        if(timeouts[i] == app->session.timeout_ms) return i;
    return 1;
}

static void build(AesApp* app) {
    submenu_reset(app->submenu);
    submenu_set_header(app->submenu, "Settings");
    submenu_add_item(app->submenu, labels[cur(app)], SetTimeout, cb, app);
    submenu_add_item(app->submenu, "Lock now", SetLock, cb, app);
    view_dispatcher_switch_to_view(app->vd, AesViewSubmenu);
}

void aes_scene_settings_on_enter(void* ctx) {
    build(ctx);
}

bool aes_scene_settings_on_event(void* ctx, SceneManagerEvent ev) {
    AesApp* app = ctx;
    if(ev.type != SceneManagerEventTypeCustom || ev.event < AesEventMenuBase) return false;
    if(ev.event - AesEventMenuBase == SetLock) {
        aes_lock_all(app);
    } else {
        app->session.timeout_ms = timeouts[(cur(app) + 1) % 3];
        aes_session_touch(&app->session);
        build(app);
    }
    return true;
}

void aes_scene_settings_on_exit(void* ctx) {
    submenu_reset(((AesApp*)ctx)->submenu);
}
