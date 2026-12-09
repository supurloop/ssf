/* --------------------------------------------------------------------------------------------- */
/* Small System Framework -- ssfcli configuration                                                */
/* --------------------------------------------------------------------------------------------- */
#ifndef SSF_CLI_OPT_H_INCLUDE
#define SSF_CLI_OPT_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

/* Maximum number of option fields supplied to a single CLI command */
#ifndef SSF_CLI_MAX_OPTS
#define SSF_CLI_MAX_OPTS (5u)
#endif

/* Maximum number of argument fields supplied to a single CLI command */
#ifndef SSF_CLI_MAX_ARGS
#define SSF_CLI_MAX_ARGS (5u)
#endif

/* Maximum size of CLI's command line string, including NULL terminator */
#ifndef SSF_CLI_MAX_CMD_LINE_SIZE
#define SSF_CLI_MAX_CMD_LINE_SIZE (80u)
#endif

/* Maximum number of cmds that can be registered in the CLI */
#ifndef SSF_CLI_MAX_CMDS
#define SSF_CLI_MAX_CMDS (10u)
#endif

/* Maximum number of cmds in the CLI history buffer */
#ifndef SSF_CLI_MAX_CMD_HIST
#define SSF_CLI_MAX_CMD_HIST (6u)
#endif

#ifdef __cplusplus
}
#endif

#endif /* SSF_CLI_OPT_H_INCLUDE */
