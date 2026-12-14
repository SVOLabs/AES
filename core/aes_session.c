#include "aes_session.h"
#include "sov_format.h"
#include <string.h>

void aes_session_init(AesSession* s, FuriTimerCallback cb, void* ctx) {
    memset(s, 0, sizeof(*s));
    s->timeout_ms = 120000;   // 2 min default
    s->idle = furi_timer_alloc(cb, FuriTimerTypeOnce, ctx);
}

void aes_session_free(AesSession* s) {
    furi_timer_free(s->idle);
}

void aes_session_unlock(AesSession* s, const uint8_t key[32]) {
    memcpy(s->key, key, 32);
    s->unlocked = true;
    s->hold = false;
    furi_timer_start(s->idle, furi_ms_to_ticks(s->timeout_ms));
}

void aes_session_lock(AesSession* s) {
    furi_timer_stop(s->idle);
    sov_secure_zero(s->key, sizeof(s->key));
    s->unlocked = false;
    s->hold = false;
}

void aes_session_touch(AesSession* s) {
    if(s->unlocked && !s->hold) furi_timer_restart(s->idle, furi_ms_to_ticks(s->timeout_ms));
}

void aes_session_hold(AesSession* s, bool hold) {
    s->hold = hold;
    if(!s->unlocked) return;
    if(hold) furi_timer_stop(s->idle);
    else furi_timer_restart(s->idle, furi_ms_to_ticks(s->timeout_ms));
}
