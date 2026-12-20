# Private networks (GRE, IPIP, FOU and VXLAN)

The panel can join your servers into a **private network**: each pair gets a GRE or VXLAN link with
private addresses (`10.77.0.1`, `10.77.0.2`, ...) that the panel hands out so that **no two are
ever the same**, however many servers there are. A tunnel, direct or reverse, can then listen on
and dial those private addresses, so it never uses the servers' public ones.

## What GRE is, and what it is not

GRE is a feature of the Linux kernel (`ip tunnel ... mode gre`), not a Kariz transport. Kariz's
own transports are unchanged; a tunnel simply uses the private addresses. The tunnel's records
are still encrypted by Kariz (its token and cipher), so what crosses the wire is encrypted even
though GRE itself is not.

GRE is plain IP protocol 47. It is easy to recognise, and some providers and NATs block it or
do not forward it. It suits two servers whose public addresses reach each other; **it is not for
hiding from filtering**. The panel tests that packets pass before it keeps a link, and says so
if they do not.

## GRE, IPIP, FOU or VXLAN

A network is one kind, chosen when it is made, and all its links are of that kind.

| | GRE | IPIP | FOU | VXLAN |
|---|---|---|---|---|
| On the wire | IP protocol 47 | IP protocol 4 | IPIP inside UDP to one port (5555 unless you pick another) | UDP datagrams to one port (4789 unless you pick another) |
| Added per packet | 28 bytes (MTU 1472) | 20 bytes (MTU 1480) | 28 bytes (MTU 1472) | 50 bytes (MTU 1450) |
| Over IPv6 | `ip6gre`: 48 bytes (MTU 1452) | no | no | 70 bytes (MTU 1430) |
| Passes where | protocol 47 is let through | protocol 4 is let through | UDP to that port is let through | UDP to that port is let through |
| Kernel module | `ip_gre` (`ip6_gre` over IPv6) | `ipip` | `fou` and `ipip` | `vxlan` |
| Carries | IP packets | IP packets | IP packets | Ethernet frames |
| Needs on both servers | any version | a Kariz that knows IPIP | a Kariz that knows FOU | Kariz 2.6 or newer |

**IPIP** is the lightest of all: only the outer IPv4 header. **FOU** (foo-over-UDP) is IPIP with
a UDP header between: for a path that drops protocols 47 and 4 but carries UDP, like VXLAN, but
it carries IP packets rather than Ethernet frames, so it adds 22 bytes less, and the `gre`
transport (the kernel forward) runs over it. The source port of each FOU packet follows its flow,
so a path that spreads flows by port can spread them. Each server opens the network's port for
FOU once, whatever the number of links on it, and closes it with its last link.

Neither has a key, so the kernel tells their tunnels apart by the two addresses alone: two
servers get **one IPIP or FOU link at most**, whichever network it is in (another is refused
with *these two servers already have an IPIP or FOU link*). Neither is encrypted; both run
between IPv4 addresses only.

FOU carries IPIP, not GRE, on purpose. With GRE inside, a receiving server whose kernel merges
packets (GRO, on by default) dropped most of them: on Ubuntu 24.04's kernel between the test
servers, a download over GRE in FOU ran at a tenth of the speed of the same path over GRE, with
the drops counted as `UdpInErrors`. Merged GRE-in-UDP packets lose their UDP-tunnel mark, and the
FOU socket drops what it takes for plain UDP; IPIP's merge keeps the mark.

Pick **VXLAN** when GRE does not get through between your two servers (a provider or a NAT that
drops protocol 47) but UDP does; otherwise GRE is lighter. VXLAN is no harder to recognise than
GRE: it is plain UDP to a fixed port, and the frames inside are not encrypted by it (the Kariz
tunnels over it still are). If one port is blocked, make a second VXLAN network on another port:
every network has its own.

Each VXLAN link has one peer: its interface sends everything to the other server's public
address, so nothing is flooded and no multicast is needed. Its **VNI** (the number that tells
VXLAN links apart) is chosen by the panel so that no two VXLAN links of a server share one: the
kernel takes a VNI once per port on a server, whoever the other end is.

## NeoObfs, FakeTCP and AmneziaWG: links in user space

The four kinds above are the kernel's own tunnels: fast, but easy to recognise, and none of them
encrypted. Where a path filters them, two more kinds are run by Kariz itself, as a program per link
(`kariz link-run`, the systemd unit `kariz-link@NAME`). Like IPIP and FOU they carry IP packets, so
the `gre` transport (the kernel forward) and every other transport run over them, and the
benchmark tests them as a path of their own.

| | NeoObfs | FakeTCP | AmneziaWG |
|---|---|---|---|
| On the wire | UDP datagrams that carry no fixed bytes: random-looking from the first byte | TLS application-data records inside one TCP connection (sequence numbers that add up), built by hand | WireGuard, with junk datagrams before each handshake, random padding before every message, and its message types moved into four secret ranges |
| Ports | each link a UDP port of its own: the network's first port (24400 unless you pick another) plus the link's number; the same port on both servers | each link a TCP port of its own (from 24600); one end listens on it, the other dials it | each link a UDP port of its own (from 25200), like NeoObfs |
| Added per packet | up to 78 bytes (MTU 1422) | up to 107 bytes (MTU 1393): TCP with the timestamp option, as Linux sends | up to 82 bytes (MTU 1418) |
| Encrypted | yes: ChaCha20-Poly1305, a key per direction from the link's secret | yes, the same | yes: WireGuard's own (Noise IK with a preshared key), keys from the link's secret |
| Passes where | UDP passes, even where GRE, IPIP and FOU are filtered | UDP is cut or slowed and TCP passes | UDP passes but WireGuard is recognised and blocked |
| Needs on both servers | `/dev/net/tun` and Kariz 2.9.1 or newer | the same, and root (a raw socket; the program adds the firewall rules that keep the kernel from resetting the connection, as Paqet does) | `/dev/net/tun` and Kariz 2.9.1 or newer |

Each link has a secret of its own, which the panel makes and gives only to the link's two agents;
it is in the link's config on each server (`/etc/kariz-panel/links/NAME.toml`, readable by root
only) and never on the page. Nothing inside a link is resent or ordered, so the TCP of a tunnel
across it runs at the speed of the path, not slowed down by a TCP underneath (the reason both are
much faster than a userspace transport over the same path).

NeoObfs is NeoTunnel's NeoObfs (MIT License), FakeTCP is C-Tunnel's `faketcp` method, whose
carrier came from BackPack's PCK, and AmneziaWG's disguise is the one BackPack configures for its
AmneziaWG engine (both AGPL-3.0), over BoringTun's WireGuard; see NOTICE. None is wire-compatible
with the original: a Kariz link talks to a Kariz link.

## Over IPv6

A link runs between the two servers' public **IPv4** addresses, or between their **IPv6**
addresses: a network is made one way or the other (*Runs over*: IPv4 or IPv6), and one link of
it can be made, or moved, the other way. GRE over IPv6 is `ip6gre`; VXLAN over IPv6 is the same
VXLAN interface with IPv6 ends. Either way the link's own addresses stay a private IPv4 `/30`, so
the tunnels over it, an agent that reaches the panel through it and the benchmark are the same.

Use it where IPv6 is open between two servers and IPv4 GRE (or UDP) is filtered, or where one
provider routes IPv6 better. It costs 20 bytes more per packet (the IPv6 header is larger).
`ip6gre` is made with `encaplimit none`: without it the kernel puts an 8-byte option in every
packet, which many networks drop, and the link would be made with nothing crossing it.

Each server needs a public IPv6 address the others reach it at: the panel takes the one its
agent reports, and under *Server addresses* each server has an IPv6 field to set another (shown
once a network or a server has IPv6). Both servers of an IPv6 link need Kariz 2.7 or newer and a
kernel with IPv6 and the module (`ip6_gre`, or `vxlan`); the panel checks before it makes
anything and names the server that cannot.

**Move a link** between IPv4 and IPv6 with *Move to IPv6* (or *IPv4*) on its row: the panel checks
both servers, makes the link again the other way on both, and pings across it. If nothing
passes it puts the link back as it was. The link keeps its private addresses, so the tunnels over
it need nothing; they lose their connections for a moment.

## MTU

Every packet over a link gets the link's header, so a link's MTU is the path's less that header:
on a 1500-byte path, **1472** for GRE (the outer IPv4 header, 20 bytes, and the GRE header with
its key, 8) and 1450 for VXLAN, 20 less of each over IPv6. A link larger than its path loses or
splits every full-size packet, which shows as tunnels that connect but stall.

The path between two servers is not always 1500 bytes. **When the panel makes a link it measures
the path** from both servers (pings that may not be fragmented, halving between 1280 and 1500
bytes) and, if it is smaller, gives the link the MTU that fits it: a 1400-byte path makes a GRE
link of 1372. If the pings get no answer at all (ICMP filtered on the way), the link keeps the
MTU of a 1500-byte path.

The *MTU* column of each link shows its MTU and where it came from (*measured*, *set by hand*).
Click it to measure the path again, set an MTU of your own (576 up to the most the link allows),
or go back to the default. The change is made on both servers at once and **in place**: the
interface stays, so the tunnels over it keep their connections. On a server,
`kariz-panel net pmtu ADDRESS` measures the path to another server by hand.

**Every half hour the panel measures the path of every link again** (both servers, as when
it was made) and fits the link to it, in place: a path that became smaller lowers the link at
once, and one that grew raises it when two measurements in a row agree. A link whose MTU was
set by hand is left alone, and so is one with a server that is offline or older than 2.7. Each
change is in the audit log (*link kz-XXXXX MTU 1472 -> 1372 ...*).

Before 2.7 a GRE link had 1476, 4 bytes too many for its keyed header. A server that runs an
older agent keeps 1476 (it could only change it by making the link again); once it runs 2.7 its
links change to 1472 in place, by themselves. Changing a link's MTU from the panel needs 2.7 on
both servers.

## Is a link up?

A GRE or VXLAN link has no handshake: its interface is up as soon as it is made, whether or not
anything reaches the other end. So **each server pings the other end's private address across
every link every five seconds**, and the *Networks* page shows a dot on each link: green when
both ends get answers, red when one does not (fifteen seconds without an answer), and dashed
when neither server says (offline, or an agent older than 2.9). Hover it for what each end
says: the round trip, or how long it has had no answer.

A red link says under it which end gets no answer. When the server of that end has a firewall
that looks like it drops GRE (an `INPUT` rule that drops protocol 47 or everything, or a DROP
policy with nothing that accepts GRE), it names the rule and the one to add, for example
`iptables -I INPUT -p gre -s PEER -j ACCEPT`. The panel never adds it itself. The firewall is
read only while a link is silent, at most once a minute, and jumps to other chains are not
followed (ufw's, say): a firewall it cannot read says nothing rather than something wrong.

## Use it

1. **Servers need an address.** On the *Networks* page, under *Server addresses*, set the
   address each server is reached at by the others (an IPv4 address; the panel's own server is
   filled in from the address you opened the panel by). GRE needs both ends. For links over IPv6
   each server has an IPv6 address too (its own public one, unless you set another).
2. **Make a network:** *New network*, the link type (GRE, or VXLAN and its UDP port), whether its
   links run over IPv4 or IPv6, a name and a pool, for example `10.77.0.0/16`. The pool
   must be inside `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` or `100.64.0.0/10`, be `/24` or
   larger, not overlap another network, and not overlap a network any connected server already
   routes (Docker's `172.17.0.0/16`, a cloud's private network...). The panel says which server
   and which route when it does.
3. **Add links:** *Add links*, pick the servers. A **mesh** joins every pair (three servers, three
   links; N servers, N(N-1)/2); **hub and spoke** joins one server to each of the others (N-1
   links), for many servers. *Runs over* can make this batch over IPv4 or IPv6 whatever the
   network's own choice; a server without an address of that kind cannot be picked. For each link
   the panel checks that both servers can make the link
   (GRE or VXLAN, and for VXLAN that both run 2.6 or newer, over IPv6 2.7),
   takes the first free `/30` (two usable addresses and nothing else), makes the interface on
   both, and pings across it. If the ping fails the link is removed again and you are told why.
   Then it measures the path MTU ([above](#mtu)).
4. **Use it in a tunnel:** in the wizard, a tunnel (reverse or direct) has *Use a private network
   (GRE or VXLAN) between these servers*. The tunnel then listens on the private address of the server
   that accepts its connections (the entry when reverse, the exit when direct) and the other server
   dials it. If the two servers have no link yet in that network, the panel makes one first
   (and removes it again if the tunnel cannot be made).
5. **Change it later:** the tunnel's edit page shows the network it runs over. Tick or untick it,
   or pick another network, and save: both sides are changed together and put back if they do not
   connect. Unticked, the tunnel goes back to the public addresses (you give the address to dial);
   the link stays for other tunnels.

## The agent's link over a network

A server that already has a GRE link to the panel's own server can send its **agent** through it:
the agent dials the panel at the panel's address on the link (such as `10.77.0.1`) instead of a
public one. Nothing is different for the agent otherwise: all four transports work over it.

- In *Servers*, *Edit* (or *Reconnect*, for a server that is offline) offers that address, labelled
  *GRE · network*, beside the public ones, and picks it by itself for a server whose agent already
  connects that way. Make the code and run it on the server as usual; the server keeps its name,
  tunnels and links. A server whose agent comes in through a link shows *via GRE* on its card.
- **A new server can join over GRE alone** ([below](#add-a-server-over-gre)).
- The link comes back by itself after a reboot: the agent makes the links it had before it dials
  the panel, from the settings it saved. The panel's own server does the same, and the agents port
  listens on every address, so open it in the firewall for the link's interface too.
- A link that an agent reaches the panel through **cannot be deleted** (like a link a tunnel uses):
  the panel would lose the only way it has to ask that server anything. Switch the agent back to a
  public address first (*Servers*, *Edit*). If it happens anyway (the server's public address
  changed, GRE blocked on the path), the server shows offline: *Reconnect* it with a public address.

## Add a server over GRE

For a server that can reach the panel's server **only over GRE** (the agents port is filtered
between them, GRE is not): *Servers*, *Add server*, **Over a GRE link**, and type the new
server's public IPv4 address. That is all there is to fill in. An IPv6 address makes the link over
IPv6, between it and the panel server's IPv6 address (both need 2.7 or newer).

**Over a VXLAN link** beside it does the same with a VXLAN link, for when GRE does not pass but
UDP does: the link's addresses come from the first VXLAN network, or from a new one the panel
makes (`kariz-vxlan`, UDP 4789, on the first free pool), and then only UDP to that network's
port has to pass, both ways. The new server needs Kariz 2.6 or newer, which the command installs.
*The panel connects to it* and a server's *Edit* (*Across a private link*) have the same choice,
GRE or VXLAN, for a new link.

1. The panel lists the server (it shows *waiting for its agent*), gives the link between the two
   a `/30` of a network (the first one there is; with none, it makes `kariz`, `10.77.0.0/16` or
   the next free pool), and makes **its own end of the GRE link now**, from its public address
   to the one you typed.
2. You run the command it shows on the new server, as root (it installs Kariz first if needed).
   The join code carries the server's end of the link: the agent makes it, then dials the panel's
   private address across it (such as `10.77.0.2`). The server turns *online*, *via GRE*.
3. Only GRE (IP protocol 47) has to pass between the two public addresses, or, when the link's
   network is a VXLAN one, UDP to its port. The link is saved on both servers and comes back
   after a reboot, before the agent dials.

The panel must know its own server's public IPv4 address (*Networks*, *Server addresses*); it is
shown in the dialog. A code works once, for 10 minutes: if it runs out, *New command* on the
waiting server's card makes another (it carries the link too). *Remove* on that card takes the
server, its link and the panel's end of it away again. An address another server has already is
refused: bring that server back with *Reconnect* instead.

## The rules the panel keeps

- No address is given twice, ever, until its link is deleted. The database refuses a repeated
  subnet or address whatever the code does, so even two requests at the same moment cannot
  both win.
- Two networks never overlap, and a pool never overlaps what a connected server routes. A
  link's `/30` also skips any block that overlaps a route of either of its two servers.
- Two links between the same pair get different GRE keys (the number that tells the kernel two
  GRE tunnels between the same two addresses apart), the smallest one not yet used. A VXLAN link
  takes the smallest VNI that no other link of either of its two servers has.
- A server that changes its public address keeps its private ones: set the new address on the
  page and the panel sends every link of that server again.
- A link a tunnel still uses (its listen or dial address is one of the link's), or that a
  server's agent reaches the panel through, cannot be deleted. Deleting a tunnel keeps its link (the panel does not guess you are done with it).
- Removing a server removes its links: the server itself is told to remove its interfaces first
  (when it is connected), and the servers on their other ends remove theirs.
- An update does not break a network. The panel remembers the address each server was last known
  by, so after it restarts it still sends every server its whole list of links, and it never sends
  a partial one (an agent removes what is not in the list). An agent that only restarts leaves
  GRE interfaces the kernel already has alone, so the tunnels over them keep their connections.

## Deleting

Deleting a link, or a network with all its links (*Delete with its N links*), **always works and
never waits on a server**. The panel asks first, and lists each server of the links with what
happens on it: *removed now*, or, for one that is offline, *removed as soon as it connects*.

The link goes from the panel at once. Then each server is asked to remove the interface, all at the
same time and for at most five seconds each. A server that is offline, does not answer in time or
says no is remembered: it is asked again when it connects (before its links are sent, so an old
interface is never in the way of a new one) and every five minutes, until it says the interface
is gone. Until then no new link takes that interface's name or its addresses. The message after a
delete says which servers remove it later.

What still stops a delete is named with a way out: a link a tunnel listens on or dials (*Open*
the tunnel and take it off the network, or delete it), and a link a server's agent reaches the
panel through (reconnect that server with a public address). If that server is offline and may be
gone for good, *Delete anyway* removes the link; its agent cannot come back through it, so join
it again with a new code.

A server removed from the panel while it is offline keeps its `kz-` interfaces (it is never asked
again): remove its agent there (`kariz-manager`, remove the agent) and they go too.

## On the servers

The agent makes **one `ip` invocation per step**, with fixed arguments and values it has
checked: `ip tunnel add kz-XXXXX mode gre local A remote B key K ttl 64`, `ip addr add
ADDR/30 dev kz-XXXXX`, `ip link set kz-XXXXX mtu 1472 up`; for VXLAN the first is
`ip link add kz-XXXXX type vxlan id VNI local A remote B dstport PORT ttl 64` and the MTU is
1450; over IPv6 the first is `ip link add kz-XXXXX type ip6gre local A6 remote B6 key K hoplimit 64
encaplimit none` (or the VXLAN one with IPv6 ends). A new MTU is set with `ip link set ... mtu`
alone. It only ever touches interfaces named `kz-` and up to eight small letters or digits; it
takes a link as data, never a command.
The links are kept in `net.toml` beside `agent.toml` (`/etc/kariz-panel/net.toml`), and the
panel sends the whole list again whenever an agent connects, so a reboot, or a change made
while a server was away, is put right by itself: links that are missing or changed are made,
and links that are no longer wanted are removed.

- The panel is where the links are made, shown and removed. On a server, `ip -br addr show` lists
  its `kz-` interfaces and `ip -s link show kz-XXXXX` shows one with its counters.
- **Servers that cannot do it:** GRE needs root and the `ip_gre` module (over IPv6 `ip6_gre`,
  and IPv6 turned on), VXLAN the `vxlan` module. Some containers and VPS types (OpenVZ) do not allow them: the panel says `cannot make
  GRE interfaces` (or VXLAN) for that server and does not try. An agent older than 2.6 cannot
  make VXLAN at all: the panel names it and asks for an update.
- **A firewall in between** that drops IP protocol 47 makes the test fail ("packets do not pass
  ... over GRE"). Open it on the server that receives, for example
  `iptables -I INPUT -p gre -s PEER -j ACCEPT`, or use another mode. For VXLAN it is UDP to the
  network's port on **both** servers ("packets do not pass ... over VXLAN: ... UDP port 4789"):
  `iptables -I INPUT -p udp --dport 4789 -s PEER -j ACCEPT`. Over IPv6 the same goes for
  `ip6tables` (`ip6tables -I INPUT -p gre -s PEER -j ACCEPT`). The panel never changes a
  firewall itself.

## Testing

`tests/gre_ns.sh` (run by CI as root) builds two network namespaces as two servers, makes GRE
links between them with the agent's code, pings across, makes a second link between the same
pair, checks that a filtered GRE path fails the test, runs a Kariz tunnel over the private
addresses end to end, and removes the links. Then it does the same with VXLAN links: one on port
4789, a second between the same pair (which the kernel refuses with the same VNI, and takes with
the next), one on port 8472 with VNI 1 again, a filtered port, and the saved list. It also
changes a link's MTU and checks that the interface stayed the same one, measures the path MTU
(1500, then 1400 on a smaller path), and makes `ip6gre` and VXLAN links between IPv6 addresses
that a full-size packet that may not be fragmented crosses whole.
