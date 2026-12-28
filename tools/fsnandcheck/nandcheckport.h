/* Joins an unmodified ssfnand.c to the device of nandcheck.c. Included before every source. */
#ifndef NANDCHECKPORT_H
#define NANDCHECKPORT_H

#include <stdint.h>
#include <stdbool.h>
#include "ssfnand.h"

bool DevRead(uint16_t block, uint16_t page, uint8_t *dataOut, uint8_t *spareOut,
             SSFNANDEcc_t *eccOut, uint8_t *bitsOut);
bool DevProgram(uint16_t block, uint16_t page, const uint8_t *data);
bool DevErase(uint16_t block);

#define SSF_NAND_PORT_READ(ctx, block, page, data, spare, ecc, bits) \
    ((void)(ctx), DevRead(block, page, data, spare, ecc, bits))
#define SSF_NAND_PORT_PROGRAM(ctx, block, page, data, spare) \
    ((void)(ctx), (void)(spare), DevProgram(block, page, data))
#define SSF_NAND_PORT_ERASE(ctx, block) ((void)(ctx), DevErase(block))

#endif
