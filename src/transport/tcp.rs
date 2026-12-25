//! Plain TCP transport.

use std::io;
use std::net::SocketAddr;

use socket2::{SockRef, TcpKeepalive};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

use crate::config::Tuning;

pub struct TcpTransportListener {
    inner: TcpListener,
    tuning: Tuning,
}

impl TcpTransportListener {
    pub async fn bind(addr: &str, tuning: &Tuning) -> io::Result<Self> {
        crate::listen::reserve_listen(addr);
        Ok(Self {
            inner: TcpListener::bind(addr).await?,
            tuning: tuning.clone(),
        })
    }

    pub async fn accept(&self) -> io::Result<(TcpStream, SocketAddr)> {
        let (stream, peer) = self.inner.accept().await?;
        tune_tunnel_socket(&stream, &self.tuning)?;
        Ok((stream, peer))
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

pub struct TcpTransportDialer {
    addr: String,
    tuning: Tuning,
}

impl TcpTransportDialer {
    pub fn new(addr: &str, tuning: &Tuning) -> Self {
        Self {
            addr: addr.to_owned(),
            tuning: tuning.clone(),
        }
    }

    pub async fn dial(&self) -> io::Result<TcpStream> {
        let stream = match &self.tuning.proxy {
            Some(proxy) => {
                let stream = proxy.connect(&self.addr, &self.tuning).await?;
                stream.set_nodelay(self.tuning.nodelay)?;
                stream
            }
            None => connect(&self.addr, &self.tuning).await?,
        };
        tune_tunnel_socket(&stream, &self.tuning)?;
        Ok(stream)
    }
}

/// Connects to `addr` (resolved on every call) within the configured dial timeout.
pub async fn connect(addr: &str, tuning: &Tuning) -> io::Result<TcpStream> {
    let stream = timeout(tuning.dial_timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("connect to {addr} timed out"),
            )
        })??;
    stream.set_nodelay(tuning.nodelay)?;
    keep_alive(&stream, tuning)?;
    Ok(stream)
}

/// TCP keepalive on a user's or a target's connection, so one whose other end vanished
/// (a phone that changed networks, a NAT that forgot it) is noticed and closed instead of
/// staying open for good.
pub fn keep_alive(stream: &TcpStream, tuning: &Tuning) -> io::Result<()> {
    let keepalive = TcpKeepalive::new()
        .with_time(tuning.keepalive)
        .with_interval(tuning.keepalive);
    SockRef::from(stream).set_tcp_keepalive(&keepalive)
}

/// Socket options for long-lived tunnel connections: nodelay plus TCP keepalive,
/// so NAT mappings stay open and dead peers are noticed, the congestion control (see
/// [`Tuning::tcp_congestion`]), and with mux a small unsent-data limit (see
/// [`Tuning::notsent_lowat`]).
fn tune_tunnel_socket(stream: &TcpStream, tuning: &Tuning) -> io::Result<()> {
    stream.set_nodelay(tuning.nodelay)?;
    let keepalive = TcpKeepalive::new()
        .with_time(tuning.keepalive)
        .with_interval(tuning.keepalive);
    let sock = SockRef::from(stream);
    sock.set_tcp_keepalive(&keepalive)?;
    super::mark_dscp(&sock, tuning.dscp);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(name) = &tuning.tcp_congestion {
        // A kernel without it (or one that does not let this process load it) keeps its
        // own: slower on a lossy path, but no reason to fail.
        if let Err(e) = sock.set_tcp_congestion(name.as_bytes()) {
            tracing::debug!(error = %e, congestion = %name, "TCP congestion control not set");
        }
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(lowat) = tuning.notsent_lowat {
        // Only a latency optimisation: an old kernel without it is no reason to fail.
        if let Err(e) = sock.set_tcp_notsent_lowat(lowat) {
            tracing::debug!(error = %e, "TCP_NOTSENT_LOWAT not available");
        }
    }
    Ok(())
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod tests {
    use super::*;
    use crate::config::Profile;

    /// Both ends take the congestion control asked for, when the kernel has it (`reno`
    /// is built into every Linux kernel); one it does not have is no error.
    #[tokio::test]
    async fn tunnel_sockets_get_the_congestion_control() {
        for (asked, want) in [(Some("reno"), Some("reno")), (Some("nosuchcc"), None)] {
            let tuning = Tuning {
                tcp_congestion: asked.map(str::to_owned),
                ..Tuning::for_profile(Profile::Balanced)
            };
            let listener = TcpTransportListener::bind("127.0.0.1:0", &tuning)
                .await
                .unwrap();
            let addr = listener.local_addr().unwrap().to_string();
            let dialer = TcpTransportDialer::new(&addr, &tuning);
            let (dialed, accepted) = tokio::join!(dialer.dial(), listener.accept());
            for stream in [&dialed.unwrap(), &accepted.unwrap().0] {
                let got = SockRef::from(stream).tcp_congestion().unwrap();
                let got = String::from_utf8_lossy(&got);
                let got = got.trim_end_matches('\0');
                match want {
                    Some(w) => assert_eq!(got, w),
                    None => assert_ne!(got, "nosuchcc"),
                }
            }
        }
    }

    #[tokio::test]
    async fn tunnel_sockets_get_the_unsent_limit() {
        for lowat in [None, Some(16 * 1024)] {
            let tuning = Tuning {
                notsent_lowat: lowat,
                ..Tuning::for_profile(Profile::Balanced)
            };
            let listener = TcpTransportListener::bind("127.0.0.1:0", &tuning)
                .await
                .unwrap();
            let addr = listener.local_addr().unwrap().to_string();
            let dialer = TcpTransportDialer::new(&addr, &tuning);
            let (dialed, accepted) = tokio::join!(dialer.dial(), listener.accept());
            for stream in [&dialed.unwrap(), &accepted.unwrap().0] {
                let got = SockRef::from(stream).tcp_notsent_lowat().unwrap();
                match lowat {
                    Some(v) => assert_eq!(got, v),
                    // Kernel default: no limit.
                    None => assert!(got == 0 || got == u32::MAX, "{got}"),
                }
            }
        }
    }
}
