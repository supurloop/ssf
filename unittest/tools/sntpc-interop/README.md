# sntpc-interop — SNTP client interop set

Runs the [ssfsntpc](../../../docs/_net/ssfsntpc.md) client over real loopback UDP sockets
([ssfnetsock](../../../_net/README.md#ssfnetsock-tcp-and-udp-transport) datagram mode) against a real
NTP server and a scripted one, and, with `--public`, against public NTP services; it checks
every outcome. Linux only; needs `chronyd` (chrony), `python3`, `gcc` and `ninja`. Not part of
`unittest/ssf`: it needs servers.

```sh
unittest/tools/sntpc-interop/run.sh               # every row
unittest/tools/sntpc-interop/run.sh --public      # also the public rows (internet; see below)
unittest/tools/sntpc-interop/run.sh --asan        # the driver built against the ASan / UBSan objects
unittest/tools/sntpc-interop/run.sh --self-test   # a client without the origin check: exactly the
                                         # rows named *origin* must fail
unittest/tools/sntpc-interop/run.sh --only TEXT   # only the rows whose name contains TEXT
unittest/tools/sntpc-interop/run.sh --verbose     # show what every row saw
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
- `docex.py` — extracts the [Example](../../../docs/_net/ssfsntpc.md#example) of ssfsntpc.md, points its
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

## Public rows (`--public`)

Five rows, each one run of the driver with a 2 s reply timeout and a 3 s resolve timeout:

| Row | Servers | Expected |
|-----|---------|----------|
| public_pool | pool.ntp.org | a time from server 0, no event |
| public_cloudflare | time.cloudflare.com | the same |
| public_nist | time.nist.gov | the same |
| public_google | time.google.com | the same |
| public_failover | 192.0.2.1 (TEST-NET-1, never answers), time.cloudflare.com | NO_REPLY from 0 at the 2 s timeout, then a time from 1 |

Each time must have stratum 1 to 15, leap 0 to 2, a year from 2026, and a delay and
uncertainty under 1 s. When the host clock is synchronized (`timedatectl` NTPSynchronized=yes)
the offset from it must be at most 50 ms plus the reply's uncertainty; otherwise the offset is
shown but not judged.

Network trouble is told apart from a client bug. A name that does not resolve skips its row. A
row that fails is followed by one plain SNTP query from Python to the same name; if that gets
no answer within 2 s either, the row is skipped (UDP 123 blocked, or the service down), and only
otherwise does it fail. Skips are counted, and the exit status is 2 if any row was skipped.

Traffic: a run sends one query to each name, plus a second to time.cloudflare.com (the failover
row) at least 4.5 s after the first; a failing row adds one query from Python. That keeps to
NIST's limit of one query per 4 s and the NTP Pool's request that tests stay modest. Please do
not run the public set in a loop or from CI; products should use their own
[NTP Pool vendor zone](https://www.ntppool.org/en/vendors.html) (see ssfsntpc.md
"Configuration").

The client's poll interval (at least an hour) and retry backoff (at least 64 s) are not waited
for here; the unit tests and `fuzz_sntpc` cover them.

## Results

2026-12-03, x86-64 Fedora, chrony 4.9: 37 local rows pass, also with `--asan`, and on three
repeated runs; `--self-test` fails exactly the two origin rows. chronyd's times were within about
2 ms of the host clock, with a 1 to 2 ms delay (the client measures in 1 ms ticks).

2026-12-03, the same host, its clock synchronized by the system's chronyd: the 5 public rows
pass, also with `--asan`. Offsets from the host clock were within 5 ms:

| Server | Stratum | Delay | Uncertainty |
|--------|---------|-------|-------------|
| pool.ntp.org | 2 | 77 ms | 74 ms |
| time.cloudflare.com | 3 | 26 ms | 19 ms |
| time.nist.gov | 1 ("NIST") | 63 ms | 34 ms |
| time.google.com | 1 ("GOOG") | 32 ms | 17 ms |

The failover row got NO_REPLY from 192.0.2.1 at 2,001 ms and Cloudflare's time at 2,029 ms. Two
hand runs checked the classification: a name that resolves but never answers NTP
(example.com) was skipped, and a client that refuses every reply (its stratum check inverted)
failed.

Services change; a public row that fails is first checked by hand with another NTP client
before ssfsntpc is suspected.
