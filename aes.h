#pragma once
#include <furi.h>
#include <gui/gui.h>
#include <gui/view_dispatcher.h>
#include <gui/scene_manager.h>
#include <gui/modules/submenu.h>
#include <gui/modules/text_input.h>
#include <gui/modules/popup.h>
#include <gui/modules/dialog_ex.h>
#include <dialogs/dialogs.h>
#include "core/aes_session.h"
#include "core/aes_store.h"
#include "scenes/aes_scene.h"

typedef enum { AesViewSubmenu, AesViewTextInput, AesViewPopup, AesViewDialog } AesView;

typedef enum {
    AesEventLock = 100,   // idle timer fired
    AesEventPinDone,
    AesEventNameDone,
    AesEventNo,
    AesEventYes,
    AesEventImportPick,
    AesEventPopupDone,
    AesEventMenuBase = 200, // submenu indexes are added to this
} AesEvent;

typedef enum {
    AesPendingNone,
    AesPendingDelete,
    AesPendingExport,
    AesPendingDeleteOriginal,
    AesPendingEmuTemp,   // emulate via stock app using a temp plaintext file
} AesPending;

typedef struct {
    Gui* gui;
    ViewDispatcher* vd;
    SceneManager* sm;
    Submenu* submenu;
    TextInput* text;
    Popup* popup;
    DialogEx* dialog;
    FuriPubSub* input_events;
    FuriPubSubSubscription* input_sub;

    AesSession session;
    AesStore store;

    char pin[33];    // up to 32 chars
    char pin2[33];   // confirmation entry on first run
    char name[33];
    char sel_id[AES_ID_LEN + 1];
    AesPending pending;
    FuriString* import_path;
} AesApp;

void aes_lock_all(AesApp* app);
// Popup that returns AesEventPopupDone to the current scene when it times out.
void aes_show_message(AesApp* app, const char* header, const char* text);
// Decrypts the selected entry to AES_TMP_DIR, queues the stock app on it, then exits AES.
bool aes_emulate_via_temp(AesApp* app);
