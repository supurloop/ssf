/* --------------------------------------------------------------------------------------------- */
/* Small System Framework -- ssfnand configuration                                               */
/* --------------------------------------------------------------------------------------------- */
#ifndef SSF_NAND_OPT_H_INCLUDE
#define SSF_NAND_OPT_H_INCLUDE

#include "ssfport.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Most injected bit errors one ssfnandsim instance tracks at once */
#ifndef SSF_NAND_SIM_MAX_ERRORS
#define SSF_NAND_SIM_MAX_ERRORS     (16u)
#endif

/* Most ECC codewords per page ssfnandsim supports */
#ifndef SSF_NAND_SIM_MAX_CODEWORDS
#define SSF_NAND_SIM_MAX_CODEWORDS  (16u)
#endif

#if (SSF_NAND_SIM_MAX_ERRORS < 1u) || (SSF_NAND_SIM_MAX_ERRORS > 65535u)
#error SSF_NAND_SIM_MAX_ERRORS must be 1..65535.
#endif
#if (SSF_NAND_SIM_MAX_CODEWORDS < 1u) || (SSF_NAND_SIM_MAX_CODEWORDS > 16u)
#error SSF_NAND_SIM_MAX_CODEWORDS must be 1..16.
#endif

#ifdef __cplusplus
}
#endif

#endif /* SSF_NAND_OPT_H_INCLUDE */
