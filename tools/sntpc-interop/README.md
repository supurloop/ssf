# sntpc-interop — SNTP client interop set

Runs the [ssfsntpc](../../_net/ssfsntpc.md) client over real loopback UDP sockets
([ssfnetsock](../../_net/README.md#ssfnetsock-tcp-and-udp-transport) datagram mode) against a real
NTP server and a scripted one, and checks every outcome. Linux only; needs `chronyd` (chrony),
`python3`, `gcc` and `ninja`. Not part of `./ssf`: it needs servers.

```sh
tools/sntpc-interop/run.sh               # every row
tools/sntpc-interop/run.sh --asan        # the driver built against the ASan / UBSan objects
tools/sntpc-interop/run.sh --self-test   # a client without the origin check: exactly the
                                         # rows named *origin* must fail
tools/sntpc-interop/run.sh --only TEXT   # only the rows whose name contains TEXT
tools/sntpc-interop/run.sh --verbose     # show what every row saw
```

## Pieces

- `sntpc_interop.c` — the driver: ssfsm + ssfsntpc + ssfnetsock (UDP), linked against the unit-test
  build's objects. It starts the client on 1 to 3 `--server HOST:PORT`, runs the application loop
  until a time (or `--until disabled | failed | none`), stops it, and prints a line per callback:
  `time ... stratum= leap= refid= delay_ms= unc_ms= offset_ms= year=` (offset: the client's UTC
  minus `CLOCK_REALTIME`), `event NAME server=N ms=T`, `end state=S`. `--runs N` starts and stops
  N times; `--reply-ms` / `--resolve-ms` set the timeouts (1 s by default).
- `interop.py` — the rows. It starts two private `chronyd` on 127.0.0.1 (unprivileged `-U`, never
  touching the clock `-x`, serving the host clock as stratum 8; one rate-limited to send
  Kiss-o'-Death RATE) and, per row, Python NTP responders scripted to send any reply bytes,
  several datagrams, a reply from another port, or nothing; each responder checks every request
  the client sends. The system's own chronyd is not used or changed.
- `docex.py` — extracts the [Example](../../_net/ssfsntpc.md#example) of ssfsntpc.md, points its
  first server at the local chronyd and runs it: it must get a time, set ssfrtc to within half a
  second of the host clock, and stop.

## Rows

| Set | What is checked |
|-----|-----------------|
| chrony | A time from chronyd by `127.0.0.1` and by `localhost` (stratum 8, refid 127.127.1.1, within 50 ms of the host clock); three Start / Stop runs; failover from a silent server to chronyd after the reply timeout; Kiss-o'-Death RATE from the rate-limited chronyd |
| reply | A good reply's fields; NTPv3; extension bytes after the header; an era-1 time (2040); leap indicators 1 and 2 passed on; a server clock an hour ahead (the client follows the server); a duplicate reply giving one time |
| refuse | DENY and RSTR (DISABLED), RATE (no time, stays on the server), another kiss code, LI 3, stratum 16, T2 zero, T3 before T2, root dispersion over 1 s, a server interval 2 s longer than the round trip |
| discard | A short datagram, a client-mode packet, a wrong origin and a reply from another source port before the real reply (ignored: one time, no event); a wrong origin or another port alone (NO_REPLY at the reply timeout) |
| network | ICMP port unreachable (NO_REPLY at once, not at the timeout); a silent server (at the timeout); failover across three servers; DENY on all three; a name lookup (`localhost`) |
| request | Every request: 48 bytes, LI 0, VN 4, mode 3, all zero but a nonzero transmit timestamp; a fresh nonce and source port per query |
| docs | The ssfsntpc.md Example against chronyd |

The client's poll interval (at least an hour) and retry backoff (at least 64 s) are not waited
for here; the unit tests and `fuzz_sntpc` cover them.

## Results

2026-12-03, x86-64 Fedora, chrony 4.9: 37 rows pass, also with `--asan`, and on three repeated
runs; `--self-test` fails exactly the two origin rows. chronyd's times were within about 2 ms of
the host clock, with a 1 to 2 ms delay (the client measures in 1 ms ticks).
