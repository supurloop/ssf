/* --------------------------------------------------------------------------------------------- */
/* nandport: ssfnand's port macros on the device model of nandfuzz.c. run.sh includes it before  */
/* every source (SSF_NAND_ENABLE_STORAGE_SIM is 0).                                              */
/* --------------------------------------------------------------------------------------------- */
#ifndef NANDPORT_H_INCLUDE
#define NANDPORT_H_INCLUDE

#include <stdint.h>
#include <stdbool.h>
#include "ssfnand.h"

bool DevRead(uint16_t block, uint16_t page, uint8_t *dataOut, uint8_t *spareOut,
             SSFNANDEcc_t *eccOut);
bool DevProgram(uint16_t block, uint16_t page, const uint8_t *data);
bool DevErase(uint16_t block);

#define SSF_NAND_PORT_READ(ctx, block, page, dataOut, spareOut, eccOut) \
    ((void)(ctx), DevRead(block, page, dataOut, spareOut, eccOut))
#define SSF_NAND_PORT_PROGRAM(ctx, block, page, data) ((void)(ctx), DevProgram(block, page, data))
#define SSF_NAND_PORT_ERASE(ctx, block) ((void)(ctx), DevErase(block))

#endif /* NANDPORT_H_INCLUDE */
