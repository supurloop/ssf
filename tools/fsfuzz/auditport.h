/* --------------------------------------------------------------------------------------------- */
/* The flash port of fsaudit.c, fsraudit.c, fsimage.c and fsrimage.c, each with a flash model of */
/* its own: a fault of ssffssim cannot hide one of a module from them.                           */
/* --------------------------------------------------------------------------------------------- */
#ifndef AUDITPORT_H_INCLUDE
#define AUDITPORT_H_INCLUDE
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdarg.h>

bool PRead(void *ctx, uint32_t off, uint8_t *buf, size_t len);
bool PProg(void *ctx, uint32_t off, const uint8_t *data, size_t len);
bool PErase(void *ctx, uint32_t off);
bool PBusy(void *ctx);

#define SSF_FS_ENABLE_STORAGE_SIM 0
#define SSF_FSR_ENABLE_STORAGE_SIM 0
#define SSF_FS_PORT_READ(c, o, b, l) PRead(c, o, b, l)
#define SSF_FS_PORT_PROGRAM(c, o, d, l) PProg(c, o, d, l)
#define SSF_FS_PORT_ERASE_START(c, o) PErase(c, o)
#define SSF_FS_PORT_IS_BUSY(c) PBusy(c)
#define SSF_FSR_PORT_READ(c, o, b, l) PRead(c, o, b, l)
#define SSF_FSR_PORT_PROGRAM(c, o, d, l) PProg(c, o, d, l)
#define SSF_FSR_PORT_ERASE_START(c, o) PErase(c, o)
#define SSF_FSR_PORT_IS_BUSY(c) PBusy(c)
#endif /* AUDITPORT_H_INCLUDE */
