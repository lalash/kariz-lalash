//! The sealed datagram of a user-space link (`kariz link-run`).
//!
//! The inner header (type, padding length, sequence number, time), the replay window and
//! the clock check of a fresh receiver are ported from NeoObfs, NeoTunnel's user-space
//! tunnel (`internal/obfs/codec.go`, https://github.com/neoauroraproject/neotunnel, MIT
//! License, Copyright (c) 2026 NeoAurora). The cipher differs: ChaCha20-Poly1305 (ring)
//! with a 12-byte nonce made of the sequence number, hidden by a mask taken from the
//! ciphertext (as QUIC protects its packet numbers), instead of XChaCha20's random
//! 24-byte nonce. So the two are not wire-compatible, and the datagram is still noise
//! from its first byte:
//!
//! ```text
//! nonce(12) ^ mask | seal( type(1) padlen(1) seq(8) time(4) | packet | padding ) | tag(16)
//! mask = BLAKE3(hp_key, the 16 bytes after the nonce)[..12]
//! ```
//!
//! `seq` starts at the sender's clock in nanoseconds and counts up, so it keeps growing
//! across restarts and a nonce is never used twice with one key; the receiver drops
//! replays with a sliding window, and a receiver that has heard nothing yet refuses a
//! datagram whose time is more than 15 minutes off its own clock (recorded traffic).

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};

const NONCE: usize = 12;
const HEADER: usize = 14;
const TAG: usize = 16;
/// What a datagram adds to the packet it carries, before padding.
pub const OVERHEAD: usize = NONCE + HEADER + TAG;

/// A datagram that carries an IP packet.
pub const DATA: u8 = 1;
/// A datagram that carries nothing: it keeps NAT state open and tells the far end where
/// this end is.
pub const KEEPALIVE: u8 = 2;

/// Sequence numbers a receiver remembers behind the highest one.
const WINDOW: u64 = 4096;
/// How far the clock of a sender may be from the receiver's, when the receiver starts.
const MAX_SKEW: Duration = Duration::from_secs(15 * 60);

fn unix_now() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

fn key(secret: &[u8], label: &str) -> [u8; 32] {
    blake3::derive_key(&format!("kariz ulink v1 {label}"), secret)
}

/// The sealing half of one end: safe to share between tasks.
pub struct Sealer {
    key: LessSafeKey,
    hp: [u8; 32],
    pad_key: [u8; 32],
    seq: AtomicU64,
    padding: u8,
}

/// The opening half of one end: owns the replay window.
pub struct Opener {
    key: LessSafeKey,
    hp: [u8; 32],
    top: u64,
    bits: [u64; (WINDOW / 64) as usize],
    /// The clock a fresh receiver checks against (the tests move it).
    now: fn() -> Duration,
}

/// The two halves of an end. `kind` keeps the keys of different carriers apart, `side` is
/// 0 on one end and 1 on the other, and `padding` is the most random bytes added to a
/// datagram (to blur its size).
pub fn pair(secret: &[u8], kind: &str, side: u8, padding: u8) -> (Sealer, Opener) {
    let (me, them) = (side & 1, 1 - (side & 1));
    let aead = |label: String| {
        let k = key(secret, &label);
        LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &k).expect("a 32-byte key"))
    };
    let sealer = Sealer {
        key: aead(format!("{kind} data {me}>{them}")),
        hp: key(secret, &format!("{kind} mask {me}>{them}")),
        pad_key: key(secret, &format!("{kind} pad {me}>{them}")),
        seq: AtomicU64::new(unix_now().as_nanos() as u64),
        padding,
    };
    let opener = Opener {
        key: aead(format!("{kind} data {them}>{me}")),
        hp: key(secret, &format!("{kind} mask {them}>{me}")),
        top: 0,
        bits: [0; (WINDOW / 64) as usize],
        now: unix_now,
    };
    (sealer, opener)
}

fn mask(hp: &[u8; 32], sample: &[u8]) -> [u8; NONCE] {
    let hash = blake3::keyed_hash(hp, sample);
    let mut m = [0u8; NONCE];
    m.copy_from_slice(&hash.as_bytes()[..NONCE]);
    m
}

impl Sealer {
    /// The largest datagram a packet of `n` bytes becomes.
    pub fn room(&self, n: usize) -> usize {
        n + OVERHEAD + self.padding as usize
    }

    /// Writes the datagram of `packet` (of type `typ`) to the end of `out`.
    pub fn seal(&self, typ: u8, packet: &[u8], out: &mut Vec<u8>) {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let pad = if self.padding == 0 {
            0
        } else {
            let h = blake3::keyed_hash(&self.pad_key, &seq.to_le_bytes());
            h.as_bytes()[0] % (self.padding + 1)
        };
        let start = out.len();
        let mut nonce = [0u8; NONCE];
        nonce[..8].copy_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&[0u8; NONCE]);
        out.push(typ);
        out.push(pad);
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&(unix_now().as_secs() as u32).to_be_bytes());
        out.extend_from_slice(packet);
        out.resize(out.len() + pad as usize, 0);
        let tag = self
            .key
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::empty(),
                &mut out[start + NONCE..],
            )
            .expect("a datagram fits ChaCha20-Poly1305");
        out.extend_from_slice(tag.as_ref());
        let m = mask(&self.hp, &out[start + NONCE..start + NONCE + 16]);
        for (i, b) in out[start..start + NONCE].iter_mut().enumerate() {
            *b = nonce[i] ^ m[i];
        }
    }
}

impl Opener {
    /// Authenticates and decrypts a datagram in place: its type and the packet it carries,
    /// or `None` for anything that is not a fresh datagram of this link.
    pub fn open<'a>(&mut self, d: &'a mut [u8]) -> Option<(u8, &'a [u8])> {
        if d.len() < OVERHEAD {
            return None;
        }
        let m = mask(&self.hp, &d[NONCE..NONCE + 16]);
        let mut nonce = [0u8; NONCE];
        for i in 0..NONCE {
            nonce[i] = d[i] ^ m[i];
        }
        let plain = self
            .key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::empty(),
                &mut d[NONCE..],
            )
            .ok()?;
        let typ = plain[0];
        let pad = plain[1] as usize;
        let seq = u64::from_be_bytes(plain[2..10].try_into().ok()?);
        let time = u32::from_be_bytes(plain[10..14].try_into().ok()?) as u64;
        if plain.len() < HEADER + pad || seq.to_be_bytes()[..] != nonce[..8] {
            return None;
        }
        if self.top == 0 {
            let now = (self.now)().as_secs();
            if now.abs_diff(time) > MAX_SKEW.as_secs() {
                return None;
            }
        }
        if !self.accept(seq) {
            return None;
        }
        let end = plain.len() - pad;
        Some((typ, &plain[HEADER..end]))
    }

    fn slot(seq: u64) -> (usize, u64) {
        let i = seq % WINDOW;
        ((i / 64) as usize, 1 << (i % 64))
    }

    fn has(&self, seq: u64) -> bool {
        let (i, m) = Self::slot(seq);
        self.bits[i] & m != 0
    }

    fn set(&mut self, seq: u64, on: bool) {
        let (i, m) = Self::slot(seq);
        if on {
            self.bits[i] |= m;
        } else {
            self.bits[i] &= !m;
        }
    }

    /// The sliding window: a number above the highest moves it, one inside it is taken
    /// once, one below it is too old.
    fn accept(&mut self, seq: u64) -> bool {
        if self.top == 0 || seq > self.top {
            if self.top == 0 || seq - self.top >= WINDOW {
                self.bits = [0; (WINDOW / 64) as usize];
            } else {
                for s in self.top + 1..seq {
                    self.set(s, false);
                }
            }
            self.top = seq;
        } else if self.top - seq >= WINDOW || self.has(seq) {
            return false;
        }
        self.set(seq, true);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ends(padding: u8) -> ((Sealer, Opener), (Sealer, Opener)) {
        (
            pair(b"secret", "obfs", 0, padding),
            pair(b"secret", "obfs", 1, padding),
        )
    }

    #[test]
    fn a_datagram_opens_on_the_other_end_only() {
        let ((s0, mut o0), (s1, mut o1)) = ends(16);
        let mut d = Vec::new();
        s0.seal(DATA, b"an ip packet", &mut d);
        assert!(d.len() >= b"an ip packet".len() + OVERHEAD);
        assert!(d.len() <= s0.room(12));
        // its own end cannot open it (the keys of the two directions differ)
        assert!(o0.open(&mut d.clone()).is_none());
        let (typ, packet) = o1.open(&mut d).unwrap();
        assert_eq!((typ, packet), (DATA, &b"an ip packet"[..]));
        let mut back = Vec::new();
        s1.seal(KEEPALIVE, b"", &mut back);
        assert_eq!(o0.open(&mut back).unwrap(), (KEEPALIVE, &b""[..]));
    }

    #[test]
    fn a_replay_a_changed_byte_another_secret_or_kind_is_refused() {
        let ((s0, _), (_, mut o1)) = ends(0);
        let mut d = Vec::new();
        s0.seal(DATA, b"x", &mut d);
        let copy = d.clone();
        assert!(o1.open(&mut d).is_some());
        assert!(o1.open(&mut copy.clone()).is_none(), "a replay");
        let mut changed = Vec::new();
        s0.seal(DATA, b"y", &mut changed);
        changed[20] ^= 1;
        assert!(o1.open(&mut changed).is_none());
        let (_, mut other) = pair(b"another", "obfs", 1, 0);
        let mut d = Vec::new();
        s0.seal(DATA, b"z", &mut d);
        assert!(other.open(&mut d.clone()).is_none());
        let (_, mut faketcp) = pair(b"secret", "faketcp", 1, 0);
        assert!(faketcp.open(&mut d).is_none());
    }

    #[test]
    fn late_datagrams_inside_the_window_are_taken_once_and_old_ones_not_at_all() {
        let ((s0, _), (_, mut o1)) = ends(0);
        let sealed: Vec<Vec<u8>> = (0..WINDOW + 10)
            .map(|_| {
                let mut d = Vec::new();
                s0.seal(DATA, b"p", &mut d);
                d
            })
            .collect();
        // the newest first, then one just inside the window, then one that fell out
        assert!(o1.open(&mut sealed[WINDOW as usize + 9].clone()).is_some());
        assert!(o1.open(&mut sealed[20].clone()).is_some());
        assert!(o1.open(&mut sealed[20].clone()).is_none());
        assert!(o1.open(&mut sealed[5].clone()).is_none());
    }

    #[test]
    fn no_two_datagrams_of_one_packet_share_a_byte_pattern() {
        let ((s0, _), _) = ends(0);
        let (mut a, mut b) = (Vec::new(), Vec::new());
        s0.seal(DATA, &[0u8; 64], &mut a);
        s0.seal(DATA, &[0u8; 64], &mut b);
        assert_eq!(a.len(), b.len());
        // nonce, header and body all differ: nothing fixed for a filter to match
        assert_ne!(a[..12], b[..12]);
        assert_ne!(a[12..40], b[12..40]);
    }

    #[test]
    fn a_fresh_receiver_refuses_a_datagram_from_far_off_in_time() {
        let ((s0, _), (_, mut o1)) = ends(0);
        let mut d = Vec::new();
        s0.seal(DATA, b"old", &mut d);
        o1.now = || unix_now() + Duration::from_secs(3600);
        assert!(o1.open(&mut d.clone()).is_none());
        o1.now = unix_now;
        assert!(o1.open(&mut d).is_some());
    }
}
