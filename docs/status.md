# Status

A running Kariz answers `status` on its control socket, on both sides: whether the other
side is connected, the round-trip time, the last error, and what goes through each
forwarded port. `kariz status` shows it on the server; the web panel reads it every
second.

## `kariz status`

On either server, while the tunnel runs:

```bash
kariz status -c /etc/kariz/main.toml
```

```text
  tunnel main · entry · reverse · tcpmux · up 1 d 2 h
  exit side  connected · 2 of 2 sessions · rtt 38 ms · for 1 h 0 min · 140 of 8192 streams
  health     ● users can connect · 46 ms to 127.0.0.1:443 · checked 4 s ago
  forward    [::]:443 -> 127.0.0.1:443 (tcp)       12 open   ↑ 1.2 Mbit/s  ↓ 41.8 Mbit/s
             [::]:2053 -> 127.0.0.1:53 (tcp+udp)    0 open   3 flows  ↑ 12 kbit/s  ↓ 30 kbit/s
```

It reads the counters twice, one second apart, to show rates. The streams turn yellow at
80 % of the limit. `health` is the entry side's probe (below): when it fails it says why,
for example *new connections do not get through (3 in a row): every tunnel connection is
full*, or *127.0.0.1:443 cannot be reached from the exit side*.

| Option | Meaning |
|---|---|
| `-c, --config FILE` | the tunnel's config (default `/etc/kariz/config.toml`) |
| `--watch` | redraw every second until Ctrl+C |
| `--json` | print the daemon's document as is (one reading, no rates) |

Exit codes: 0 when the daemon answered, 3 when it is not running (nothing listens on the
control socket), 1 for other errors. The web panel shows the same on each tunnel's page.

## The control socket

Each side opens a Unix socket next to its config: `/etc/kariz/main.sock` for
`/etc/kariz/main.toml`, or `[control] socket`. Only its owner can open it (mode 0600).
There is none on Windows.

One request per connection, one line:

```text
client -> daemon   status\n
daemon -> client   ---\n<JSON document>\n
```

or `! <error text>\n`. The request is cheap (it reads counters and never touches the
tunnel), and any number of clients may ask at once.

## The document

```json
{
  "status_version": 1,
  "kariz": "0.7.0",
  "role": "entry",
  "mode": "reverse",
  "transport": "tcpmux",
  "profile": "balanced",
  "uptime_secs": 93600,
  "peer": {
    "connected": true,
    "sessions": 2,
    "sessions_wanted": null,
    "connected_secs": 3600,
    "rtt_ms": 38.4,
    "handshakes_ok": 14,
    "handshakes_failed": 0,
    "last_error": null,
    "streams": 140,
    "streams_max": 8192,
    "full": 0
  },
  "totals": {
    "bytes_up": 104857600, "bytes_down": 2147483648,
    "tcp_open": 12, "tcp_total": 5120, "udp_flows": 3, "udp_total": 88
  },
  "forwards": [
    {
      "listen": "[::]:443", "target": "127.0.0.1:443", "protocol": "tcp",
      "tcp_open": 12, "tcp_total": 5120, "udp_flows": 0, "udp_total": 0,
      "bytes_up": 104857600, "bytes_down": 2147483648, "open_failures": 0,
      "refused_per_ip": 0
    }
  ],
  "probe": {
    "outcome": "ok", "ms": 46, "target": "127.0.0.1:443", "error": null,
    "fails": 0, "target_fails": 0, "ok_total": 233, "failed_total": 0, "secs_ago": 4
  }
}
```

Readers must ignore fields they do not know: later versions add fields and raise
`status_version` only for changes that break readers.

### Top level

| Field | Meaning |
|---|---|
| `status_version` | the document's format version (1) |
| `kariz` | the daemon's version |
| `role`, `mode`, `transport`, `profile` | as in its config |
| `uptime_secs` | since the daemon started |

### `peer`: the other side

| Field | Meaning |
|---|---|
| `connected` | with mux (and QUIC): at least one session is up. Without mux: the last attempt to connect or authenticate succeeded |
| `sessions` | live sessions; `null` without mux |
| `sessions_wanted` | how many the dialing side keeps up (`mux.connections`); `null` on the accepting side and without mux |
| `connected_secs` | how long the oldest live session has been up (without mux: since the last success; a `gre` tunnel: since the other side answers its pings without a break); `null` while not connected |
| `rtt_ms` | round-trip time to the other side, averaged over the sessions: from mux pings (smoothed, 7/8 old + 1/8 new) or QUIC's own estimate; on a `gre` tunnel the last ping across the link. `null` for others without mux, and until the first ping is answered |
| `handshakes_ok`, `handshakes_failed` | tunnel handshakes since start, both directions. On a listening side, failures include connections from scanners |
| `last_error` | `{ "secs_ago": 12, "text": "authentication failed" }` for the last failed connect or handshake, or `null`. A refused or unreachable other side shows at once; a token mismatch takes longer: the listening side keeps a failed connection open for a random 5-30 s before it gives up (so probes learn nothing), and the dialing side reports it when its handshake times out (`tuning.handshake_timeout_secs`, 10 s) |
| `streams`, `streams_max` | with mux: streams open over all live sessions, and how many those sessions take (`mux.max_streams` each; a session that is being replaced takes none). `null` without mux |
| `full` | new connections and flows that failed because every session was full (entry side) |

### `totals` and `forwards`

On the entry side, one entry per `[[forward]]` rule, in config order, and their sum in
`totals`. `up` is from users towards the targets, `down` is back to the users.

| Field | Meaning |
|---|---|
| `tcp_open`, `tcp_total` | user connections open now, and since start. On a `gre` tunnel they are counted from the kernel's connection tracking, every few seconds; a connection that moved nothing for an hour is left out |
| `udp_flows`, `udp_total` | UDP flows (one per client address) open now, and since start |
| `bytes_up`, `bytes_down` | since start, counted as data flows (not when a connection ends) |
| `open_failures` | user connections and flows that could not be carried: no session to the exit side in time, every session full, or the exit could not reach the target |
| `refused_per_ip` | user connections and flows closed at once because their address had `tuning.max_conns_per_ip` open |

Byte counts are totals; a reader gets rates by asking twice. UDP bytes of a busy flow are
added in batches of 64 packets or at least once a second, so a UDP rate read over a
one-second window can lag by up to a second.

On the exit side `forwards` is empty and `totals` holds the bytes to and from all
targets (connection counts are 0), and there is an `exit` object:

| Field | Meaning |
|---|---|
| `exit.streams_total` | user connections and UDP flows served since start |
| `exit.dial_failures` | targets that could not be reached |
| `exit.last_dial_error` | `{ "secs_ago", "text" }` with the target and the reason, or `null` |

### `probe`: can a user get through

A tunnel can be connected and still let no one through: every session full, or the target
(Xray, for example) down. Every 15 seconds the entry side opens a connection the way a
user's is opened and has the exit side connect to a target, one forwarded target at a time
(only the tunnel itself when nothing but UDP is forwarded). The exit side answers and
closes; it does not count probes as users. `probe` is the last result (absent until the
first, about 5 seconds after the start):

| Field | Meaning |
|---|---|
| `outcome` | `ok`; `target_failed` (the exit side could not connect to `target`); `failed` (no way through: no session, every session full, or no answer in 10 s); `unsupported` (the exit side is older than 2.4; it is asked again every 10 minutes) |
| `ms` | from starting to open until the exit side answered; `null` when it did not |
| `target` | what the exit side was asked to connect to; empty for the tunnel alone |
| `error` | why it failed, or `null` |
| `fails`, `target_fails` | `failed` and `target_failed` results in a row |
| `ok_total`, `failed_total` | since start |
| `secs_ago` | since the last probe |

The web panel shows this on each tunnel's page and in *Needs attention*, and the Telegram
bot tells when three probes in a row fail ([Telegram](telegram.md)).

### `wire`: what the network really carried

From 2.7.0-beta.2. `totals` counts the users' bytes; `wire` counts everything this side's
sockets put on the network and took from it: the users' bytes on every leg, the tunnel's
encryption and framing, handshakes and pings, TCP's retransmissions, KCP's resends and FEC
parity, and the IP, TCP and UDP headers. It is what the panel's
[usage](using-the-panel.md#usage) is made from.

```json
"wire": {
  "exact": true,
  "user":   { "sent": { "bytes": 2219041832, "packets": 1520342, "headers": 79057784, "resend": 312904 },
              "received": { "bytes": 141327210, "packets": 790311, "headers": 41096172, "resend": 0 } },
  "link":   { "sent": { "...": 0 }, "received": { "...": 0 } },
  "target": { "sent": { "...": 0 }, "received": { "...": 0 } },
  "local":  { "sent": { "...": 0 }, "received": { "...": 0 } },
  "tests": 0
}
```

| Field | Meaning |
|---|---|
| `user`, `link`, `target` | the three legs: users and the entry side; the two sides of the tunnel; the exit side and the targets. Each has `sent` and `received` |
| `local` | sockets over the loopback (a target or a user on the same server). Their bytes reach no network card, so the panel leaves them out |
| `bytes` | everything at the IP level, since the side started: payload, `headers` and `resend` |
| `packets` | TCP segments (as the kernel counts them, with retransmissions and bare ACKs) or UDP datagrams |
| `headers` | IP (20 bytes, 40 over IPv6) plus TCP (20, and 12 more for the timestamps Linux puts in every segment) or UDP (8) for each packet |
| `resend` | of `bytes`, what was sent again: TCP retransmissions, KCP resends, FEC parity |
| `tests` | bytes of speed tests, which are in the link's bytes too |
| `exact` | `false` where TCP could not be read from the kernel (not Linux, or a kernel older than 4.19, without the retransmitted bytes) |

How it is counted: every TCP socket (users, the link, targets) is read with `TCP_INFO`, the
kernel's own counters (bytes sent with retransmissions, bytes received, segments each way), when
the status is asked for and once more just before the socket closes. UDP is counted packet by
packet where it is sent and received: the forwarded ports, KCP's socket, and a socket below QUIC
(below the seal of `quic.obfs`, so the 28 bytes it adds are in). Nothing runs in the background.

Not in here, because the daemon cannot see them: the link layer's header (14 bytes a packet on
Ethernet) and a GRE or VXLAN link's own header. The panel adds both from what the server's agent
reports and from the links it made. The handful of packets a TCP connection exchanges after it
is closed (the last FIN and ACK) are not counted either.
