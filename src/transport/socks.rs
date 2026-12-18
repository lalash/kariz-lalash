//! A SOCKS5 client for the dialing side of TCP-based transports (`[tunnel] proxy`): the
//! connection to the other side goes through a proxy, such as a local Xray client or a
//! server with a better way out. Only `CONNECT`, with no authentication or with a user
//! name and password (RFC 1928, RFC 1929). What crosses the proxy is the tunnel's own
//! encrypted stream, so the proxy learns where it goes and nothing else.

use std::io;
use std::net::IpAddr;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::config::Tuning;

/// A proxy as written in `socks5://[user:password@]host:port`.
#[derive(Clone, PartialEq, Eq)]
pub struct Socks5 {
    /// `host:port` of the proxy.
    pub addr: String,
    pub auth: Option<(String, String)>,
}

impl std::fmt::Debug for Socks5 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the password.
        f.debug_struct("Socks5")
            .field("addr", &self.addr)
            .field("auth", &self.auth.as_ref().map(|(user, _)| user))
            .finish()
    }
}

impl Socks5 {
    /// Parses `socks5://[user:password@]host:port` (`socks5h://` is taken too: the target's
    /// name is always sent to the proxy, never resolved here).
    pub fn parse(url: &str) -> Option<Self> {
        let rest = url
            .strip_prefix("socks5://")
            .or_else(|| url.strip_prefix("socks5h://"))?;
        let (auth, addr) = match rest.rsplit_once('@') {
            Some((auth, addr)) => {
                let (user, pass) = auth.split_once(':')?;
                if user.is_empty() || user.len() > 255 || pass.len() > 255 {
                    return None;
                }
                (Some((user.to_owned(), pass.to_owned())), addr)
            }
            None => (None, rest),
        };
        let (host, port) = addr.rsplit_once(':')?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let port: u16 = port.parse().ok().filter(|p| *p > 0)?;
        let host_ok = host.parse::<IpAddr>().is_ok()
            || (!host.is_empty()
                && host.len() <= 253
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-'));
        if !host_ok {
            return None;
        }
        let addr = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        Some(Self { addr, auth })
    }

    /// Opens a TCP connection to `target` (`host:port`) through the proxy, all within the
    /// dial timeout.
    pub async fn connect(&self, target: &str, tuning: &Tuning) -> io::Result<TcpStream> {
        timeout(tuning.dial_timeout, self.handshake(target))
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "connect to {target} through the proxy {} timed out",
                        self.addr
                    ),
                )
            })?
    }

    async fn handshake(&self, target: &str) -> io::Result<TcpStream> {
        let fail = |what: String| io::Error::new(io::ErrorKind::ConnectionRefused, what);
        let (host, port) = target
            .rsplit_once(':')
            .ok_or_else(|| fail(format!("{target} has no port")))?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let port: u16 = port
            .parse()
            .map_err(|_| fail(format!("{target} has no valid port")))?;
        let mut s = TcpStream::connect(&self.addr).await?;
        // Greeting: no authentication, or user name and password.
        let methods: &[u8] = if self.auth.is_some() { &[0, 2] } else { &[0] };
        let mut hello = vec![5, methods.len() as u8];
        hello.extend_from_slice(methods);
        s.write_all(&hello).await?;
        let mut chosen = [0u8; 2];
        s.read_exact(&mut chosen).await?;
        if chosen[0] != 5 {
            return Err(fail(format!("{} is not a SOCKS5 proxy", self.addr)));
        }
        match (chosen[1], &self.auth) {
            (0, _) => {}
            (2, Some((user, pass))) => {
                let mut req = vec![1, user.len() as u8];
                req.extend_from_slice(user.as_bytes());
                req.push(pass.len() as u8);
                req.extend_from_slice(pass.as_bytes());
                s.write_all(&req).await?;
                let mut answer = [0u8; 2];
                s.read_exact(&mut answer).await?;
                if answer[1] != 0 {
                    return Err(fail(format!(
                        "the proxy {} refused the user name and password",
                        self.addr
                    )));
                }
            }
            _ => {
                return Err(fail(format!(
                    "the proxy {} wants a way of signing in this does not offer",
                    self.addr
                )))
            }
        }
        // CONNECT, to an address or a name.
        let mut req = vec![5, 1, 0];
        match host.parse::<IpAddr>() {
            Ok(IpAddr::V4(a)) => {
                req.push(1);
                req.extend_from_slice(&a.octets());
            }
            Ok(IpAddr::V6(a)) => {
                req.push(4);
                req.extend_from_slice(&a.octets());
            }
            Err(_) => {
                if host.is_empty() || host.len() > 255 {
                    return Err(fail(format!("{host:?} is not a host name")));
                }
                req.push(3);
                req.push(host.len() as u8);
                req.extend_from_slice(host.as_bytes());
            }
        }
        req.extend_from_slice(&port.to_be_bytes());
        s.write_all(&req).await?;
        let mut head = [0u8; 4];
        s.read_exact(&mut head).await?;
        if head[1] != 0 {
            let why = match head[1] {
                1 => "general failure",
                2 => "not allowed by its rules",
                3 => "network unreachable",
                4 => "host unreachable",
                5 => "connection refused",
                6 => "TTL expired",
                7 => "command not supported",
                8 => "address type not supported",
                _ => "unknown error",
            };
            return Err(fail(format!(
                "the proxy {} could not reach {target}: {why}",
                self.addr
            )));
        }
        // The bound address, which nothing here needs.
        let rest = match head[3] {
            1 => 4 + 2,
            4 => 16 + 2,
            3 => {
                let mut len = [0u8; 1];
                s.read_exact(&mut len).await?;
                len[0] as usize + 2
            }
            _ => return Err(fail(format!("the proxy {} answered oddly", self.addr))),
        };
        let mut skip = vec![0u8; rest];
        s.read_exact(&mut skip).await?;
        Ok(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Profile;
    use tokio::net::TcpListener;

    #[test]
    fn proxy_urls() {
        let p = Socks5::parse("socks5://127.0.0.1:10808").unwrap();
        assert_eq!(
            (p.addr.as_str(), p.auth.is_none()),
            ("127.0.0.1:10808", true)
        );
        let p = Socks5::parse("socks5://me:s3cr:et@proxy.example.com:1080").unwrap();
        assert_eq!(p.addr, "proxy.example.com:1080");
        assert_eq!(p.auth, Some(("me".into(), "s3cr:et".into())));
        assert_eq!(
            Socks5::parse("socks5://[::1]:1080").unwrap().addr,
            "[::1]:1080"
        );
        assert!(
            !format!("{p:?}").contains("s3cr"),
            "the password is never shown"
        );
        for bad in [
            "http://127.0.0.1:8080",
            "socks5://127.0.0.1",
            "socks5://127.0.0.1:0",
            "socks5://a b:1080",
            "socks5://:pw@h:1",
        ] {
            assert!(Socks5::parse(bad).is_none(), "{bad}");
        }
    }

    /// A tiny SOCKS5 server: checks the request it gets and relays to `to`.
    async fn proxy(auth: Option<(&'static str, &'static str)>, to: String) -> String {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let (mut c, _) = l.accept().await.unwrap();
            let mut g = [0u8; 2];
            c.read_exact(&mut g).await.unwrap();
            let mut m = vec![0u8; g[1] as usize];
            c.read_exact(&mut m).await.unwrap();
            if let Some((user, pass)) = auth {
                assert!(m.contains(&2));
                c.write_all(&[5, 2]).await.unwrap();
                let mut v = [0u8; 2];
                c.read_exact(&mut v).await.unwrap();
                let mut u = vec![0u8; v[1] as usize];
                c.read_exact(&mut u).await.unwrap();
                let mut pl = [0u8; 1];
                c.read_exact(&mut pl).await.unwrap();
                let mut p = vec![0u8; pl[0] as usize];
                c.read_exact(&mut p).await.unwrap();
                let ok = u == user.as_bytes() && p == pass.as_bytes();
                c.write_all(&[1, if ok { 0 } else { 1 }]).await.unwrap();
                if !ok {
                    return;
                }
            } else {
                c.write_all(&[5, 0]).await.unwrap();
            }
            let mut h = [0u8; 4];
            c.read_exact(&mut h).await.unwrap();
            assert_eq!(&h[..3], &[5, 1, 0]);
            // The test dials a name: it reaches the proxy as one.
            assert_eq!(h[3], 3);
            let mut len = [0u8; 1];
            c.read_exact(&mut len).await.unwrap();
            let mut name = vec![0u8; len[0] as usize + 2];
            c.read_exact(&mut name).await.unwrap();
            assert_eq!(&name[..len[0] as usize], b"localhost");
            c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
            let mut s = TcpStream::connect(to).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut c, &mut s).await;
        });
        addr
    }

    async fn echo() -> (u16, tokio::task::JoinHandle<()>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let h = tokio::spawn(async move {
            let (mut c, _) = l.accept().await.unwrap();
            let mut b = [0u8; 5];
            c.read_exact(&mut b).await.unwrap();
            c.write_all(&b).await.unwrap();
        });
        (port, h)
    }

    #[tokio::test]
    async fn connects_through_a_proxy_with_and_without_a_password() {
        let tuning = Tuning::for_profile(Profile::Balanced);
        for auth in [None, Some(("me", "pw"))] {
            let (port, done) = echo().await;
            let paddr = proxy(auth, format!("127.0.0.1:{port}")).await;
            let url = match auth {
                Some((u, p)) => format!("socks5://{u}:{p}@{paddr}"),
                None => format!("socks5://{paddr}"),
            };
            let p = Socks5::parse(&url).unwrap();
            let mut s = p
                .connect(&format!("localhost:{port}"), &tuning)
                .await
                .unwrap();
            s.write_all(b"hello").await.unwrap();
            let mut b = [0u8; 5];
            s.read_exact(&mut b).await.unwrap();
            assert_eq!(&b, b"hello");
            done.await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_wrong_password_is_said() {
        let tuning = Tuning::for_profile(Profile::Balanced);
        let paddr = proxy(Some(("me", "pw")), "127.0.0.1:9".into()).await;
        let p = Socks5::parse(&format!("socks5://me:nope@{paddr}")).unwrap();
        let e = p.connect("localhost:80", &tuning).await.unwrap_err();
        assert!(e.to_string().contains("refused the user name"), "{e}");
    }
}
