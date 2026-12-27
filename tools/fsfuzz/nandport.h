/* --------------------------------------------------------------------------------------------- */
/* nandport: ssfnand's port macros on the device model of nandfuzz.c. run.sh includes it before  */
/* every source (SSF_NAND_ENABLE_STORAGE_SIM is 0).                                              */
/* --------------------------------------------------------------------------------------------- */
#ifndef NANDPORT_H_INCLUDE
#define NANDPORT_H_INCLUDE

#include <stdint.h>
#include <stdbool.h>
#include "ssfnand.h"

bool DevRead(void *ctx, uint16_t block, uint16_t page, uint8_t *dataOut, uint8_t *spareOut,
             SSFNANDEcc_t *eccOut, uint8_t *bitsOut);
bool DevProgram(void *ctx, uint16_t block, uint16_t page, const uint8_t *data,
                const uint8_t *spare);
bool DevErase(void *ctx, uint16_t block);

#define SSF_NAND_PORT_READ(ctx, block, page, dataOut, spareOut, eccOut, bitsOut) \
    DevRead(ctx, block, page, dataOut, spareOut, eccOut, bitsOut)
#define SSF_NAND_PORT_PROGRAM(ctx, block, page, data, spare) \
    DevProgram(ctx, block, page, data, spare)
#define SSF_NAND_PORT_ERASE(ctx, block) DevErase(ctx, block)

#endif /* NANDPORT_H_INCLUDE */
