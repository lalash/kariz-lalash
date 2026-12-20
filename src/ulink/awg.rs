//! The AmneziaWG link (`kind = "awg"`): WireGuard between the two servers, with the
//! obfuscation AmneziaWG adds so that a filter that knows WireGuard does not recognise it.
//!
//! WireGuard itself (the Noise IKpsk2 handshake, its keys, cookies and timers) is
//! Cloudflare's BoringTun (`boringtun`, BSD-3-Clause). The obfuscation is AmneziaWG's, as
//! BackPack by Amin Mohammadi (https://github.com/AminMGMT/BackPack, AGPL-3.0) configures it
//! for its AmneziaWG engine (`internal/amneziawg/config.go`, `config/awg.go`: junk packets
//! before a handshake, `s1`..`s4` padding before each message type, `h1`..`h4` header
//! ranges in place of WireGuard's message types):
//!
//! * before each handshake initiation, `junk_count` datagrams of random bytes, each
//!   `junk_min` to `junk_max` long;
//! * every message starts with `s1` (initiation), `s2` (response), `s3` (cookie) or `s4`
//!   (data) random bytes;
//! * WireGuard's 4-byte message type (1 to 4, the same in every WireGuard packet) is
//!   replaced by a random number from that type's range, four ranges that never overlap.
//!
//! Every value comes from the link's secret ([`Obfuscation::derive`]), as do both ends'
//! WireGuard keys and the preshared key, so the panel hands out one secret and nothing
//! else. Not wire-compatible with AmneziaWG itself: a Kariz link talks to a Kariz link.

use std::sync::atomic::{AtomicU64, Ordering};

use boringtun::x25519::{PublicKey, StaticSecret};

/// The sizes of WireGuard's handshake initiation, response and cookie reply, and the
/// header and tag of a data message.
const INIT: usize = 148;
const RESPONSE: usize = 92;
const COOKIE: usize = 64;
const DATA_MIN: usize = 32;
/// The width of each type's header range: 2^24 numbers, so 256 ranges fit in 32 bits.
const SPAN: u32 = 1 << 24;
/// The most `s4` (padding before a data message) is: it costs MTU.
pub const DATA_PAD_MAX: u32 = 7;
/// What a data message adds at most: the outer IPv4 and UDP headers, WireGuard's header
/// and tag, its padding to 16 bytes, and `s4`.
pub const OVERHEAD: u32 = 20 + 8 + DATA_MIN as u32 + 15 + DATA_PAD_MAX;

/// AmneziaWG's settings of one link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Obfuscation {
    pub junk_count: u8,
    pub junk_min: u16,
    pub junk_max: u16,
    /// `s1`..`s4`: padding before an initiation, a response, a cookie, a data message.
    pub s: [u16; 4],
    /// The first number of the `h1`..`h4` ranges, each [`SPAN`] wide.
    pub h: [u32; 4],
}

impl Obfuscation {
    /// The settings both ends of a link derive from its secret.
    pub fn derive(secret: &[u8]) -> Self {
        let k = blake3::derive_key("kariz ulink v1 awg obfuscation", secret);
        let junk_min = 40 + u16::from(k[1] % 24);
        let s1 = 15 + u16::from(k[3] % 48);
        let mut s2 = 15 + u16::from(k[4] % 48);
        // An initiation and a response must never be the same size on the wire.
        if s1 + INIT as u16 == s2 + RESPONSE as u16 {
            s2 += 1;
        }
        // Four different ranges of the 255 above the first (which holds WireGuard's own 1 to 4).
        let mut slots = [0u32; 4];
        let mut n = 0;
        let mut i = 8;
        while n < 4 {
            let slot = 1 + u32::from(k[i % 32]) % 255;
            if !slots[..n].contains(&slot) {
                slots[n] = slot;
                n += 1;
            }
            i += 1;
            if i > 8 + 64 {
                // Never in practice: fill the rest in order.
                for s in 1..=255 {
                    if n == 4 {
                        break;
                    }
                    if !slots[..n].contains(&s) {
                        slots[n] = s;
                        n += 1;
                    }
                }
            }
        }
        Self {
            junk_count: 3 + k[0] % 3,
            junk_min,
            junk_max: junk_min + 30 + u16::from(k[2] % 40),
            s: [
                s1,
                s2,
                10 + u16::from(k[5] % 24),
                u16::from(k[6]) % (DATA_PAD_MAX as u16 + 1),
            ],
            h: slots.map(|s| s * SPAN),
        }
    }

    /// The datagram of WireGuard message `msg`, written to `out` (cleared first).
    pub fn wrap(&self, msg: &[u8], out: &mut Vec<u8>, rng: &Rng) {
        out.clear();
        let typ = msg.first().copied().unwrap_or(4).clamp(1, 4) as usize - 1;
        let pad = usize::from(self.s[typ]);
        out.resize(pad + 4, 0);
        rng.fill(&mut out[..pad + 4]);
        let mut header = [0u8; 4];
        header.copy_from_slice(&out[pad..pad + 4]);
        let value = self.h[typ] + u32::from_le_bytes(header) % SPAN;
        out[pad..pad + 4].copy_from_slice(&value.to_le_bytes());
        if msg.len() > 4 {
            out.extend_from_slice(&msg[4..]);
        }
    }

    /// The WireGuard message in datagram `d`, made whole again in place; `None` for
    /// anything that is not one (junk, or another link's traffic).
    pub fn unwrap<'a>(&self, d: &'a mut [u8]) -> Option<&'a mut [u8]> {
        let in_range = |d: &[u8], at: usize, typ: usize| -> bool {
            d.get(at..at + 4).is_some_and(|b| {
                let v = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                v.wrapping_sub(self.h[typ]) < SPAN
            })
        };
        for (typ, size) in [(0, INIT), (1, RESPONSE), (2, COOKIE)] {
            let pad = usize::from(self.s[typ]);
            if d.len() == pad + size && in_range(d, pad, typ) {
                d[pad..pad + 4].copy_from_slice(&(typ as u32 + 1).to_le_bytes());
                return Some(&mut d[pad..]);
            }
        }
        let pad = usize::from(self.s[3]);
        if d.len() >= pad + DATA_MIN && in_range(d, pad, 3) {
            d[pad..pad + 4].copy_from_slice(&4u32.to_le_bytes());
            return Some(&mut d[pad..]);
        }
        None
    }

    /// The junk datagrams sent before a handshake initiation.
    pub fn junk(&self, rng: &Rng) -> Vec<Vec<u8>> {
        (0..self.junk_count)
            .map(|_| {
                let mut len = [0u8; 2];
                rng.fill(&mut len);
                let span = self.junk_max - self.junk_min + 1;
                let mut j = vec![0u8; usize::from(self.junk_min + u16::from_le_bytes(len) % span)];
                rng.fill(&mut j);
                j
            })
            .collect()
    }
}

/// Random bytes without a system call each: BLAKE3 in keyed mode over a counter, keyed
/// from the system's randomness at start.
pub struct Rng {
    key: [u8; 32],
    counter: AtomicU64,
}

impl Rng {
    pub fn new() -> Self {
        let mut key = [0u8; 32];
        let _ = getrandom::fill(&mut key);
        Self {
            key,
            counter: AtomicU64::new(0),
        }
    }

    pub fn fill(&self, buf: &mut [u8]) {
        let n = self.counter.fetch_add(1, Ordering::Relaxed);
        let mut h = blake3::Hasher::new_keyed(&self.key);
        h.update(&n.to_le_bytes());
        h.finalize_xof().fill(buf);
    }
}

impl Default for Rng {
    fn default() -> Self {
        Self::new()
    }
}

/// Both ends' WireGuard keys and the preshared key, from the link's secret: `side` 0 is
/// the dialing end.
pub fn keys(secret: &[u8], side: u8) -> (StaticSecret, PublicKey, [u8; 32]) {
    let private = |s: u8| {
        StaticSecret::from(blake3::derive_key(
            &format!("kariz ulink v1 awg key {s}"),
            secret,
        ))
    };
    let mine = private(side & 1);
    let theirs = PublicKey::from(&private(1 - (side & 1)));
    let psk = blake3::derive_key("kariz ulink v1 awg psk", secret);
    (mine, theirs, psk)
}

#[cfg(target_os = "linux")]
pub(super) use engine::run;

#[cfg(target_os = "linux")]
mod engine {
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use anyhow::{Context, Result};
    use boringtun::noise::{Tunn, TunnResult};
    use tokio::net::UdpSocket;

    use super::{keys, Obfuscation, Rng};
    use crate::ulink::tun::Tun;
    use crate::ulink::LinkConfig;

    struct Shared {
        tunn: Mutex<Tunn>,
        socket: UdpSocket,
        tun: Tun,
        obfs: Obfuscation,
        rng: Rng,
        peer: Mutex<SocketAddr>,
    }

    impl Shared {
        /// Sends WireGuard message `msg`, after the junk if it is a handshake initiation.
        async fn send(&self, msg: &[u8], out: &mut Vec<u8>) {
            let to = *self.peer.lock().unwrap();
            if msg.first() == Some(&1) {
                for j in self.obfs.junk(&self.rng) {
                    let _ = self.socket.send_to(&j, to).await;
                }
            }
            self.obfs.wrap(msg, out, &self.rng);
            if let Err(e) = self.socket.send_to(out, to).await {
                tracing::debug!(error = %e, "a datagram was not sent");
            }
        }
    }

    pub async fn run(cfg: LinkConfig, secret: Vec<u8>, tun: Tun, socket: UdpSocket) -> Result<()> {
        let (mine, theirs, psk) = keys(&secret, u8::from(!cfg.dial));
        let mut index = [0u8; 4];
        let _ = getrandom::fill(&mut index);
        let tunn = Tunn::new(
            mine,
            theirs,
            Some(psk),
            Some(10),
            u32::from_le_bytes(index) >> 8,
            None,
        );
        let peer = SocketAddr::from((cfg.remote, cfg.port));
        let shared = Arc::new(Shared {
            tunn: Mutex::new(tunn),
            socket,
            tun,
            obfs: Obfuscation::derive(&secret),
            rng: Rng::new(),
            peer: Mutex::new(peer),
        });
        // The dialing end starts the handshake at once, so the link is up before traffic.
        if cfg.dial {
            let mut dst = vec![0u8; 256];
            let msg = match shared
                .tunn
                .lock()
                .unwrap()
                .format_handshake_initiation(&mut dst, false)
            {
                TunnResult::WriteToNetwork(m) => Some(m.to_vec()),
                _ => None,
            };
            if let Some(m) = msg {
                shared.send(&m, &mut Vec::new()).await;
            }
        }
        let mut out = tokio::spawn(outbound(shared.clone()));
        let mut back = tokio::spawn(inbound(shared.clone()));
        let mut timers = tokio::spawn(timers(shared));
        let ended = tokio::select! {
            r = &mut out => r,
            r = &mut back => r,
            r = &mut timers => r,
        };
        for task in [&out, &back, &timers] {
            task.abort();
        }
        ended.context("a link task stopped")?
    }

    async fn outbound(s: Arc<Shared>) -> Result<()> {
        let mut buf = vec![0u8; 65536];
        let mut dst = vec![0u8; 65536 + 64];
        let mut out = Vec::with_capacity(65536 + 128);
        loop {
            let n = s
                .tun
                .read(&mut buf)
                .await
                .context("reading the interface")?;
            if n == 0 {
                continue;
            }
            let msg = match s.tunn.lock().unwrap().encapsulate(&buf[..n], &mut dst) {
                TunnResult::WriteToNetwork(m) => Some(m.len()),
                _ => None,
            };
            if let Some(len) = msg {
                s.send(&dst[..len], &mut out).await;
            }
        }
    }

    async fn inbound(s: Arc<Shared>) -> Result<()> {
        let mut buf = vec![0u8; 65536];
        let mut dst = vec![0u8; 65536 + 64];
        let mut out = Vec::with_capacity(65536 + 128);
        loop {
            let (n, from) = s
                .socket
                .recv_from(&mut buf)
                .await
                .context("reading the UDP socket")?;
            let Some(msg) = s.obfs.unwrap(&mut buf[..n]) else {
                continue;
            };
            // What WireGuard answers or delivers; it may have more queued after a
            // handshake, taken with an empty datagram until it is done.
            let mut first = true;
            loop {
                let step = {
                    let mut tunn = s.tunn.lock().unwrap();
                    let input: &[u8] = if first { msg } else { &[] };
                    match tunn.decapsulate(Some(from.ip()), input, &mut dst) {
                        TunnResult::WriteToNetwork(m) => Step::Send(m.len()),
                        TunnResult::WriteToTunnelV4(p, _) | TunnResult::WriteToTunnelV6(p, _) => {
                            Step::Deliver(p.len())
                        }
                        TunnResult::Done => Step::Done,
                        TunnResult::Err(_) => Step::Bad,
                    }
                };
                if first && !matches!(step, Step::Bad) {
                    let mut peer = s.peer.lock().unwrap();
                    if *peer != from {
                        tracing::info!(%from, "the other end moved");
                        *peer = from;
                    }
                }
                first = false;
                match step {
                    Step::Send(len) => s.send(&dst[..len], &mut out).await,
                    Step::Deliver(len) => {
                        if let Err(e) = s.tun.write(&dst[..len]) {
                            tracing::debug!(error = %e, "a packet was not delivered");
                        }
                        break;
                    }
                    Step::Done | Step::Bad => break,
                }
            }
        }
    }

    enum Step {
        Send(usize),
        Deliver(usize),
        Done,
        Bad,
    }

    /// WireGuard's timers: handshakes again, keepalives, giving up a dead session.
    async fn timers(s: Arc<Shared>) -> Result<()> {
        let mut dst = vec![0u8; 256];
        let mut out = Vec::with_capacity(512);
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        loop {
            tick.tick().await;
            let msg = match s.tunn.lock().unwrap().update_timers(&mut dst) {
                TunnResult::WriteToNetwork(m) => Some(m.len()),
                _ => None,
            };
            if let Some(len) = msg {
                s.send(&dst[..len], &mut out).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use boringtun::noise::{Tunn, TunnResult};

    #[test]
    fn both_ends_derive_the_same_settings_and_matching_keys() {
        let a = Obfuscation::derive(b"secret");
        assert_eq!(a, Obfuscation::derive(b"secret"));
        assert_ne!(a, Obfuscation::derive(b"another"));
        assert!((3..=5).contains(&a.junk_count));
        assert!(a.junk_min < a.junk_max);
        assert_ne!(usize::from(a.s[0]) + INIT, usize::from(a.s[1]) + RESPONSE);
        assert!(u32::from(a.s[3]) <= DATA_PAD_MAX);
        for (i, h) in a.h.iter().enumerate() {
            assert!(*h >= SPAN, "never WireGuard's own 1..4");
            assert!(!a.h[..i].contains(h), "four ranges apart");
        }
        let (m0, t0, p0) = keys(b"secret", 0);
        let (m1, t1, p1) = keys(b"secret", 1);
        assert_eq!(PublicKey::from(&m0), t1);
        assert_eq!(PublicKey::from(&m1), t0);
        assert_eq!(p0, p1);
    }

    #[test]
    fn every_message_type_goes_out_disguised_and_comes_back_whole() {
        let o = Obfuscation::derive(b"secret");
        let rng = Rng::new();
        for (typ, size) in [(1u8, INIT), (2, RESPONSE), (3, COOKIE), (4, 200)] {
            let mut msg = vec![0u8; size];
            msg[0] = typ;
            for (i, b) in msg.iter_mut().enumerate().skip(4) {
                *b = i as u8;
            }
            let mut out = Vec::new();
            o.wrap(&msg, &mut out, &rng);
            let pad = usize::from(o.s[usize::from(typ) - 1]);
            assert_eq!(out.len(), pad + size);
            assert_ne!(
                &out[pad..pad + 4],
                &[typ, 0, 0, 0],
                "no WireGuard type on the wire"
            );
            let back = o.unwrap(&mut out).expect("its own message");
            assert_eq!(back, &msg[..]);
        }
        // junk, and another link's datagrams, are not messages
        for j in o.junk(&rng) {
            let mut j = j;
            assert!((usize::from(o.junk_min)..=usize::from(o.junk_max)).contains(&j.len()));
            let _ = o.unwrap(&mut j);
        }
        let other = Obfuscation::derive(b"another");
        let mut msg = vec![0u8; 200];
        msg[0] = 4;
        let mut out = Vec::new();
        other.wrap(&msg, &mut out, &rng);
        if other.h[3] != o.h[3] && other.s[3] == o.s[3] {
            assert!(o.unwrap(&mut out).is_none());
        }
    }

    #[test]
    fn two_ends_shake_hands_and_carry_a_packet_through_the_disguise() {
        let o = Obfuscation::derive(b"secret");
        let rng = Rng::new();
        let (m0, t0, psk) = keys(b"secret", 0);
        let (m1, t1, _) = keys(b"secret", 1);
        let mut a = Tunn::new(m0, t0, Some(psk), None, 1, None);
        let mut b = Tunn::new(m1, t1, Some(psk), None, 2, None);
        let mut dst = vec![0u8; 2048];
        let mut dst2 = vec![0u8; 2048];
        let mut wire = Vec::new();
        // a -> b: initiation
        let TunnResult::WriteToNetwork(init) = a.format_handshake_initiation(&mut dst, false)
        else {
            panic!("no initiation")
        };
        o.wrap(init, &mut wire, &rng);
        let msg = o.unwrap(&mut wire).unwrap();
        // b -> a: response
        let TunnResult::WriteToNetwork(resp) = b.decapsulate(None, msg, &mut dst2) else {
            panic!("no response")
        };
        o.wrap(resp, &mut wire, &rng);
        let msg = o.unwrap(&mut wire).unwrap().to_vec();
        // a completes the handshake (and sends a keepalive)
        let keepalive = match a.decapsulate(None, &msg, &mut dst) {
            TunnResult::WriteToNetwork(k) => k.to_vec(),
            other => panic!(
                "expected the keepalive, got {}",
                matches!(other, TunnResult::Done)
            ),
        };
        o.wrap(&keepalive, &mut wire, &rng);
        let msg = o.unwrap(&mut wire).unwrap().to_vec();
        let _ = b.decapsulate(None, &msg, &mut dst2);
        // an IPv4 packet a -> b
        let mut ip = vec![0u8; 60];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&60u16.to_be_bytes());
        ip[9] = 17;
        ip[12..16].copy_from_slice(&[10, 81, 0, 1]);
        ip[16..20].copy_from_slice(&[10, 81, 0, 2]);
        let TunnResult::WriteToNetwork(data) = a.encapsulate(&ip, &mut dst) else {
            panic!("no data message")
        };
        o.wrap(data, &mut wire, &rng);
        let msg = o.unwrap(&mut wire).unwrap().to_vec();
        match b.decapsulate(None, &msg, &mut dst2) {
            TunnResult::WriteToTunnelV4(p, _) => assert_eq!(p, &ip[..]),
            _ => panic!("the packet did not arrive"),
        }
    }
}
