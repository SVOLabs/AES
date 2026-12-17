/* Trimmed from the picopass app: only what the listener needs. */
#pragma once
#include <furi.h>
#include <optimized_cipher.h>
#include "rfal_picopass.h"
#define LOCLASS_NUM_CSNS 9
#define LOCLASS_NUM_PER_CSN 2
#define PICOPASS_MAX_APP_LIMIT 32
#define PICOPASS_CSN_BLOCK_INDEX 0
#define PICOPASS_CONFIG_BLOCK_INDEX 1
#define PICOPASS_SECURE_EPURSE_BLOCK_INDEX 2
#define PICOPASS_SECURE_KD_BLOCK_INDEX 3
#define PICOPASS_SECURE_KC_BLOCK_INDEX 4
#define PICOPASS_SECURE_AIA_BLOCK_INDEX 5
#define PICOPASS_NONSECURE_AIA_BLOCK_INDEX 2
#define PICOPASS_ICLASS_PACS_CFG_BLOCK_INDEX 6
#define PICOPASS_FUSE_PERS 0x80
#define PICOPASS_FUSE_CRYPT1 0x10
#define PICOPASS_FUSE_CRYPT0 0x08
#define PICOPASS_FUSE_CRYPT10 (PICOPASS_FUSE_CRYPT1 | PICOPASS_FUSE_CRYPT0)
#define PICOPASS_FUSE_RA 0x01
typedef struct { uint8_t data[PICOPASS_BLOCK_LEN]; bool valid; } PicopassBlock;
typedef struct { PicopassBlock card_data[PICOPASS_MAX_APP_LIMIT]; } PicopassDeviceData;
