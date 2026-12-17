/* Loclass (key recovery) mode is not included: emulation only. */
#pragma once
#include <stdint.h>
#include <stdbool.h>
typedef struct LoclassWriter LoclassWriter;
#define loclass_writer_alloc() NULL
#define loclass_writer_free(w) ((void)(w))
#define loclass_writer_write_start_stop(w, s) ((void)(w))
#define loclass_writer_write_params(...) ((void)0)
