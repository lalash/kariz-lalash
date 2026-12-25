//! Sockets for the ports users connect to.
//!
//! A forward on the IPv4 wildcard (`0.0.0.0:P`) is reachable over IPv6 too: one `[::]:P`
//! socket takes both families. Hosts without IPv6 get the plain IPv4 socket, and any other
//! address is bound as written.

use std::io;
use std::net::{Ipv6Addr, SocketAddr};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::net::{TcpListener, UdpSocket};

/// The dual-stack address for `listen`, when it is an IPv4 wildcard like `0.0.0.0:4627`.
fn dual_stack(listen: &str) -> Option<SocketAddr> {
    let addr: SocketAddr = listen.parse().ok()?;
    match addr {
        SocketAddr::V4(v4) if v4.ip().is_unspecified() => {
            Some((Ipv6Addr::UNSPECIFIED, v4.port()).into())
        }
        _ => None,
    }
}

/// One non-blocking socket on `addr` taking IPv4 as well (a `[::]` socket).
fn open(addr: SocketAddr, ty: Type, protocol: Protocol) -> io::Result<Socket> {
    let socket = Socket::new(Domain::IPV6, ty, Some(protocol))?;
    socket.set_only_v6(false)?;
    socket.set_nonblocking(true)?;
    #[cfg(unix)]
    if ty == Type::STREAM {
        socket.set_reuse_address(true)?;
    }
    socket.bind(&SockAddr::from(addr))?;
    Ok(socket)
}

/// The ports the kernel gives to outgoing connections, first and last.
const EPHEMERAL: &str = "/proc/sys/net/ipv4/ip_local_port_range";
/// The ports in that range it must not give away.
const RESERVED: &str = "/proc/sys/net/ipv4/ip_local_reserved_ports";

/// The range of ports this system takes for outgoing connections (Linux; elsewhere none).
pub fn ephemeral_ports() -> Option<std::ops::RangeInclusive<u16>> {
    let text = std::fs::read_to_string(EPHEMERAL).ok()?;
    let mut ports = text.split_whitespace().map(str::parse::<u16>);
    Some(ports.next()?.ok()?..=ports.next()?.ok()?)
}

/// Whether `port` is in a list as the kernel writes it (`8080,9148-9150`).
fn listed(list: &str, port: u16) -> bool {
    list.trim().split(',').any(|part| {
        let (first, last) = part.split_once('-').unwrap_or((part, part));
        matches!((first.parse::<u16>(), last.parse::<u16>()), (Ok(a), Ok(b)) if (a..=b).contains(&port))
    })
}

/// Keeps a port this program listens on out of the ports the kernel gives to outgoing
/// connections, of any program here. Without it a busy server (thousands of proxied
/// connections) can have the port taken at the moment a service starts or restarts, and
/// listening fails with "Address in use" for as long as that connection lasts. It lasts until
/// the system restarts, stops nobody from listening on the port, and is best effort: it needs
/// root, and a loopback address or a port outside that range needs nothing.
pub fn reserve(addr: SocketAddr) {
    let port = addr.port();
    if port == 0
        || addr.ip().to_canonical().is_loopback()
        || !ephemeral_ports().is_some_and(|range| range.contains(&port))
    {
        return;
    }
    // Another Kariz service that starts now may write the list in between: look again.
    for _ in 0..3 {
        let Ok(list) = std::fs::read_to_string(RESERVED) else {
            return;
        };
        if listed(&list, port) {
            return;
        }
        let list = match list.trim() {
            "" => port.to_string(),
            list => format!("{list},{port}"),
        };
        if std::fs::write(RESERVED, list).is_err() {
            return;
        }
    }
}

/// [`reserve`], for an address as it is written in the settings.
pub fn reserve_listen(listen: &str) {
    if let Ok(addr) = listen.parse() {
        reserve(addr);
    }
}

/// Listens like [`TcpListener::bind`], on IPv6 as well for `0.0.0.0:P`.
pub async fn tcp(listen: &str) -> io::Result<TcpListener> {
    reserve_listen(listen);
    if let Some(addr) = dual_stack(listen) {
        let dual = open(addr, Type::STREAM, Protocol::TCP).and_then(|socket| {
            socket.listen(1024)?;
            TcpListener::from_std(socket.into())
        });
        if let Ok(listener) = dual {
            return Ok(listener);
        }
    }
    TcpListener::bind(listen).await
}

/// Binds like [`UdpSocket::bind`], on IPv6 as well for `0.0.0.0:P`. IPv4 peers show up as
/// IPv4-mapped addresses (`::ffff:a.b.c.d`) there.
pub async fn udp(listen: &str) -> io::Result<UdpSocket> {
    reserve_listen(listen);
    if let Some(addr) = dual_stack(listen) {
        let dual =
            open(addr, Type::DGRAM, Protocol::UDP).and_then(|s| UdpSocket::from_std(s.into()));
        if let Ok(socket) = dual {
            return Ok(socket);
        }
    }
    UdpSocket::bind(listen).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn has_ipv6() -> bool {
        std::net::TcpListener::bind("[::1]:0").is_ok()
    }

    #[test]
    fn only_the_ipv4_wildcard_is_widened() {
        assert_eq!(
            dual_stack("0.0.0.0:4627"),
            Some("[::]:4627".parse().unwrap())
        );
        assert_eq!(dual_stack("127.0.0.1:4627"), None);
        assert_eq!(dual_stack("[::]:4627"), None);
        assert_eq!(dual_stack("[::1]:4627"), None);
        assert_eq!(dual_stack("localhost:4627"), None);
    }

    #[test]
    fn a_list_of_reserved_ports_is_read() {
        for port in [8080, 9148, 9149, 9150] {
            assert!(listed("8080,9148-9150\n", port), "{port}");
        }
        for port in [80, 8081, 9147, 9151] {
            assert!(!listed("8080,9148-9150\n", port), "{port}");
        }
        assert!(!listed("\n", 8080));
    }

    #[tokio::test]
    async fn tcp_wildcard_takes_both_families() {
        let listener = tcp("0.0.0.0:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let (_, peer) = listener.accept().await.unwrap();
        assert!(peer.ip().to_canonical().is_ipv4());
        if has_ipv6() {
            tokio::net::TcpStream::connect(("::1", port)).await.unwrap();
            listener.accept().await.unwrap();
        }
    }

    #[tokio::test]
    async fn udp_wildcard_takes_both_families() {
        let socket = udp("0.0.0.0:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"a", ("127.0.0.1", port)).await.unwrap();
        let mut buf = [0u8; 8];
        let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"a");
        // The reply goes back to the peer as the socket reported it.
        socket.send_to(b"b", peer).await.unwrap();
        let (n, _) = client.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"b");
        if has_ipv6() {
            let client = UdpSocket::bind("[::1]:0").await.unwrap();
            client.send_to(b"c", ("::1", port)).await.unwrap();
            let (_, peer) = socket.recv_from(&mut buf).await.unwrap();
            socket.send_to(b"d", peer).await.unwrap();
            let (n, _) = client.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"d");
        }
    }
}
