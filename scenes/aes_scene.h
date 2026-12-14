#pragma once
#include <gui/scene_manager.h>

typedef enum {
#define ADD_SCENE(prefix, name, id) AesScene##id,
#include "aes_scene_config.h"
#undef ADD_SCENE
    AesSceneNum,
} AesScene;

extern const SceneManagerHandlers aes_scene_handlers;

#define ADD_SCENE(prefix, name, id)                                   \
    void prefix##_scene_##name##_on_enter(void*);                     \
    bool prefix##_scene_##name##_on_event(void*, SceneManagerEvent);  \
    void prefix##_scene_##name##_on_exit(void*);
#include "aes_scene_config.h"
#undef ADD_SCENE
