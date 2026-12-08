# User Interface

[SSF](../README.md)

User-facing input parsing and presentation interfaces.

| Module | Description | Source Files | Documentation |
|--------|-------------|--------------|---------------|
| ssfargv | Command line string to gobj parser | ssfargv.c, ssfargv.h | [ssfargv.md](../docs/_ui/ssfargv.md) |
| ssfcli | CLI framework | ssfcli.c, ssfcli.h | [ssfcli.md](../docs/_ui/ssfcli.md) |
| ssfvted | ANSI/VT100 terminal line editor | ssfvted.c, ssfvted.h | [ssfvted.md](../docs/_ui/ssfvted.md) |

## See Also

- [Generic Object](../docs/_codec/ssfgobj.md) — Hierarchical generic object container produced by `ssfargv`
- [Safe Strings](../docs/_codec/ssfstr.md) — Safe C string utilities for working with the buffer produced by `ssfvted`
- [Linked List](../docs/_struct/ssfll.md) — Linked list used internally by `ssfcli` for the command registry
