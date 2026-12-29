# Transports

The transport is how the tunnel travels between the two servers. It is one line,
`tunnel.transport`, and must be the same on both sides.

```mermaid
flowchart TD
    A{Does UDP reach the<br/>other server reliably?} -->|no, or unsure| B{Is there a CDN or<br/>reverse proxy in between?}
    A -->|yes| C{Is the path lossy?<br/>long, international, throttled}
    B -->|yes| WS[ws / wss]
    B -->|no| TM[tcpmux, wss to look like HTTPS,<br/>or paqet when TCP passes and UDP does not]
    C -->|yes| K[kcp<br/>or quic with BBR]
    C -->|no| TM2[tcpmux<br/>or quic]
```

| Transport | What goes over the network | Use it when |
|---|---|---|
| `tcp` | one TCP connection per user connection | simple setups, the most speed on one connection |
| `tcpmux` | a few long-lived TCP connections carrying all user connections | many user connections; fewer connections between the servers |
| `ws` | WebSocket over TCP (HTTP) | behind a CDN or reverse proxy that talks HTTP to the origin |
| `wss` | WebSocket over TLS (HTTPS) | behind a CDN, or on its own to look like an HTTPS site |
| `quic` | QUIC over UDP: streams and datagrams, TLS 1.3 | UDP flows without head-of-line blocking; paths where UDP works well |
| `kcp` | KCP over UDP, every packet encrypted, optional FEC | lossy links where TCP collapses; games |
| [`paqet`](paqet.md) | the same encrypted KCP, in raw TCP segments with no handshake (IPv4, Linux) | UDP is blocked or throttled but TCP gets through |
| [`gre`](#gre) | the kernel's own GRE: the entry server forwards its ports over a private GRE link (direct, Linux, **not encrypted**) | GRE (IP protocol 47) passes between the two servers, or IPIP, or UDP for FOU; the least CPU |

Everything except `quic` runs the same layers on top: the handshake (mutual
authentication with the token, X25519 for forward secrecy), AEAD records, and mux.

## `tcp` and `tcpmux`

`tcp` opens one tunnel connection per user connection. In reverse mode the exit keeps
`pool` connections ready so a new user does not wait for the handshake; in direct mode
the user's first bytes ride along with the handshake.

`tcpmux` is `tcp` with mux: a few long-lived connections, each carrying many streams
with their own flow control. Opening a stream costs no round trip. On Linux, Kariz sets
`TCP_NOTSENT_LOWAT` on these connections so the kernel does not hold a backlog that
UDP packets and new streams would wait behind.

Both are the fastest choice on a clean path. On a lossy one, TCP's congestion control
halves its rate on every loss: at 1 % loss on a 60 ms path, about 2 Mbit/s.

## `ws` and `wss`

A WebSocket that looks like a browser's, over plain HTTP (`ws`) or TLS (`wss`). They
work through CDNs and reverse proxies ([guide](CDN.md)).

- **Early data** (`ws.early_data = true` on the dialer) puts the tunnel hello inside
  the upgrade request, saving a round trip through the CDN.
- **Anything that is not a valid upgrade** on the configured path gets the `404` page of
  a stock nginx.
- **`wss` certificates:** a real one (Let's Encrypt), reloaded when the files change, or
  a self-signed one pinned on the dialer with `tls.pin_sha256` (`kariz pin cert.pem`).
- Keep pings at 90 s or less behind a CDN, which closes idle WebSockets after about
  100 s. `kariz check` warns otherwise.

## `quic`

QUIC (quinn), over UDP:

- Each user connection is its own QUIC stream: a lost packet delays only its own
  stream.
- UDP flows travel as QUIC datagrams. Packets too large for a datagram (above about
  1,200 bytes) go on the flow's stream instead, so they still arrive.
- Both sides prove the token with mutual TLS 1.3 using keys derived from it: no
  certificate files.
- Congestion control: `cubic` (default), `bbr` (keeps its speed under random loss, but
  fills queues; experimental in quinn) or `newreno`.
- The handshake reads as HTTP/3 (ALPN `h3`, SNI of the remote host), unless `obfs` is on.

Some networks throttle or block UDP, and UDP on port 443 in particular. Treat `quic` as
an option for paths where UDP works, with `tcpmux` or `wss` as the fallback.

### `obfs`

QUIC's first packets can be read by anyone, so a network that looks for QUIC (and filters
by the SNI in it) can spot and drop it even where other UDP passes. `obfs = true` in
`[tunnel.quic]`, on both sides, seals every UDP packet with a key derived from the token
(ChaCha20-Poly1305, as `kcp` does): on the wire there is no QUIC header or version to
match, and the port answers nothing that was not sealed with the token. It changes nothing
inside: the TLS 1.3 handshake and the streams run as before.

- It costs 28 bytes a packet (QUIC's packet size is lowered by as much, so the packets on
  the wire stay the same size) and some CPU.
- Both sides must agree. A side that does not speak it sees noise, and the other side
  times out connecting. In the panel's tunnel wizard it is a switch under the transport,
  on by default for `quic`.
- It hides the protocol, not the fact that UDP flows to this address; where all UDP is
  blocked it does not help (use `tcpmux` or `wss`).

The link between the panel and a server can be `quic` too, and that one is always sealed, with no
setting: [The web panel](panel.md#connect-another-server).

## `kcp`

KCP is an ARQ protocol over UDP that resends aggressively and keeps its rate under
loss, where TCP collapses.

- **Every UDP packet is sealed** with a key from the token, so the port answers nothing
  else and KCP's headers are hidden. The handshake, records and mux run inside it as
  over TCP.
- **Presets** from gentle to aggressive (`normal`, `fast`, `fast2`, `fast3`) or
  `manual`.
- **FEC** (`fec_data` / `fec_parity`): Reed-Solomon parity rebuilds lost packets without
  a resend. The gaming profile turns on 10 / 3.
- **UDP flows travel beside KCP's stream**, never waiting for a lost segment. With FEC
  on, lost ones are mostly rebuilt. `datagrams = false` keeps them in the stream
  instead.
- **Its window can overfill a small path.** The default (1024 packets) is sized for
  fast links; about bandwidth x RTT / 1300 packets queues less.

KCP runs in user space, a packet at a time, so on localhost it reaches a fraction of
TCP's speed (hundreds of Mbit/s). Between two servers this rarely matters.

## `paqet`

Paqet carries the packets of `kcp` (sealed with the token, with the same presets, FEC and
windows) inside raw TCP segments instead of UDP datagrams. Each segment looks like data on an
established TCP connection, and there is no handshake. It is for routes that block or throttle
UDP but let TCP through.

- **Nothing to set up.** The tunnel service opens the raw socket and adds the host firewall
  rules Paqet needs, and removes them when the tunnel stops.
- **IPv4 only, and not over GRE or VXLAN**: inside a private network a filter sees only the
  outer packets, so Paqet gains nothing there. The panel offers neither for Paqet.
- **The same settings as `kcp`:** the profile, `[tunnel.mux]`, `[tunnel.kcp]` and `[tuning]`.
- **It needs a path that passes TCP without a handshake.** A stateful firewall in front of a
  server that drops such segments stops it (`handshake timed out`).

The whole guide, with examples and troubleshooting: [Paqet over raw TCP](paqet.md).

## `gre`

`gre` is not a Kariz connection at all: it is a classic kernel GRE tunnel, like the ones most
tunnel scripts make, for two servers between which GRE (IP protocol 47) gets through. The
two servers share a GRE link of a [private network](networks.md) (the panel finds it, or makes
it and tests it first), and the **entry server's kernel forwards each port** to the exit
server's address on the link. No program carries the traffic, so it costs almost no CPU.
The link may also be an **IPIP** one (20 bytes per packet instead of 28) or a **FOU** one (IPIP
inside UDP, for a path that drops protocols 47 and 4 but carries UDP): the wizard lists the GRE, IPIP
and FOU networks, and without a choice takes one that already links the two servers, else the
first GRE one. See [GRE, IPIP, FOU or VXLAN](networks.md#gre-ipip-fou-or-vxlan).

- **Direct mode only.** A GRE link has no side that dials: the entry server forwards its ports,
  and both servers ping each other across the link, which is what *connected* means for it.
- **Not encrypted, and easy to block.** What crosses it is in the clear unless it is encrypted
  itself (VLESS with TLS or Reality, WireGuard...), and one firewall rule blocks protocol 47.
  Use the other transports to get through filtering; use `gre` where it passes and speed and
  low CPU matter.
- **Kariz changes the firewall for it** (and only for it): on the entry server, `nat
  PREROUTING` DNAT from each port to `EXIT:PORT`, `nat POSTROUTING` SNAT to the entry server's
  address on the link, `filter FORWARD` rules that let the packets through and count them (the
  tunnel's traffic, connections and quota), TCP MSS clamping in `mangle FORWARD`, and `filter INPUT` for the
  link on both servers. Every rule carries the comment `kariz-gre:NAME`; they are removed when
  the tunnel stops or is deleted, and put back by themselves if a firewall reload takes them
  away. It also turns on `net.ipv4.ip_forward` on the entry server (and leaves it on).
- **The service on the exit server must listen on every address** (`0.0.0.0`) or on its
  address on the link: the packets reach it there, not at 127.0.0.1. The target in the wizard
  stays `127.0.0.1:PORT`; only its port is used. The entry side connects to it every 15 seconds
  and says when it does not take connections ([`probe`](status.md#probe-can-a-user-get-through)).
- **IPv4 users only** (the kernel's IPv4 NAT), TCP and UDP. No PROXY headers, no packet
  duplication, no mux or cipher settings: the kernel forwards packets as they are.
- Linux, root (the tunnel service is), and `iptables` with the `nat` table on both servers.

In a config file: `transport = "gre"`, `mode = "direct"`; on the entry side `tunnel.remote` is the
exit side's address on the link (`10.77.0.2:3080`; the port is not used), on the exit side
`tunnel.listen` is its own (`10.77.0.2:3080`).

Ported in part from C-Tunnel's kernel tunnels (`scripts/ctunnel-kernel.sh`), with liveness as
in BackPack's kernel GRE.

## `wss` with a real certificate

By default a listening `wss` side serves a self-signed certificate that the dialing side pins.
In the panel you can instead choose *Let's Encrypt*, give a domain (or a public IPv4 address) that
points at the listening server, and press the button: the server runs
`kariz-manager tunnel-cert`, which stops whatever holds port 80 for a few seconds, gets the
certificate, and sets up the renewal timer. The tunnel then names the files under
`/etc/letsencrypt/live/` (`tunnel.tls.cert` / `key`), reloads them when they are renewed, and the
dialing side checks the certificate against the web's roots (no pin).

**A certificate of your own** works the same way: choose *Your own* and give the paths of its
full chain and its private key on the listening server (PEM, without a passphrase: absolute
paths ending in `.pem`, `.crt`, `.cer` or `.key`) and the domain (or IPv4 address) it is for.
Before the tunnel is changed, the server checks that the files are there and that the key is the
certificate's. It must be a certificate browsers trust (from acme.sh, your provider, a CA), since
the dialing side checks it against the web's roots; Kariz does not renew it, but the tunnel reads
the new files by itself when you do. The listening server needs 2.7.0-beta.1 or newer.

The dialing side checks it against **the name it was issued for**: the panel sets that as its
`tls.sni`, so it does not matter which address the side dials (a private GRE address, another
address of the server) or which WebSocket *Host* it sends. A certificate checked against another
name is refused, and the listening side logs `received fatal alert: BadCertificate`; in a config
written by hand, set `tls.sni` to the certificate's domain or address.

## `auto`

`transport = "auto"` is for networks where you do not know which way gets through, or where a
way that worked stops working. The listening side opens all of these at once:

| Transport | Port |
|---|---|
| `tcpmux` | TCP, the tunnel's port |
| `kcp` | UDP, the same port number |
| `ws` | TCP, the next port (the WebSocket path is made from the token) |

The dialing side starts with the one that worked last. If connecting stalls for four seconds,
or fails, it tries the next, round and round, and remembers the one that got through. It
always multiplexes and pings every 2 seconds (`tunnel.mux.ping_interval_secs` changes it), so
a link that goes quiet is dropped after about 4 seconds and made again over whichever
transport gets through. It needs the three ports open on the listening side; if the UDP or
`ws` port cannot be bound, that transport is left out (and logged), and `tcpmux` must bind.
`[tunnel.kcp]` applies to its KCP part; `[tunnel.ws]` and `[tunnel.tls]` are not used.

## Modes and transports

Every transport works in both modes. The listening side needs its port reachable:
TCP for `tcp`, `tcpmux`, `ws`, `wss` and `paqet`, UDP for `quic` and `kcp`. For `paqet`, Kariz
opens its own host firewall; a firewall in front of the server still has to let the TCP port through.
