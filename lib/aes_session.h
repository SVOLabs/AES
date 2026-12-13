#pragma once
#include <furi.h>
#include <stdbool.h>
#include <stdint.h>

typedef struct {
    bool unlocked;
    uint8_t key[32];        // AES-256 session key; lives ONLY here, only while unlocked
    FuriTimer* idle;
    uint32_t timeout_ms;
} AesSession;

void aes_session_init(AesSession* s, FuriTimerCallback idle_cb, void* ctx);
void aes_session_free(AesSession* s);
void aes_session_unlock(AesSession* s, const uint8_t key[32]);
void aes_session_lock(AesSession* s);
void aes_session_touch(AesSession* s);   // restart idle timer
