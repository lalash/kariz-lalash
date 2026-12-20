//! The dates of a certificate (PEM), read straight from its DER: how long a domain's
//! certificate has left, for the Domains card.
//!
//! Only what that needs is read: the first certificate of the file, its `tbsCertificate`,
//! and the `validity` in it (RFC 5280, 4.1). Anything else, or anything malformed, is
//! `None`, never a panic.

use base64::Engine;

/// When a certificate starts and stops being valid, in seconds since 1970-01-01 (UTC).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Validity {
    pub not_before: i64,
    pub not_after: i64,
}

/// The validity of the first certificate in `pem`.
pub fn validity(pem: &str) -> Option<Validity> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let start = pem.find(BEGIN)? + BEGIN.len();
    let end = start + pem[start..].find(END)?;
    let b64: String = pem[start..end]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let der = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    validity_der(&der)
}

/// One DER element: its tag, its contents, and what follows it.
fn element(d: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *d.first()?;
    let first = *d.get(1)?;
    let (len, head) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | usize::from(*d.get(2 + i)?);
        }
        (len, 2 + n)
    };
    let body = d.get(head..head.checked_add(len)?)?;
    Some((tag, body, &d[head + len..]))
}

fn validity_der(der: &[u8]) -> Option<Validity> {
    const SEQUENCE: u8 = 0x30;
    let (tag, cert, _) = element(der)?;
    if tag != SEQUENCE {
        return None;
    }
    let (tag, tbs, _) = element(cert)?;
    if tag != SEQUENCE {
        return None;
    }
    let mut rest = tbs;
    // version [0] EXPLICIT, when present
    if rest.first() == Some(&0xa0) {
        rest = element(rest)?.2;
    }
    // serialNumber, signature, issuer
    for _ in 0..3 {
        rest = element(rest)?.2;
    }
    let (tag, validity, _) = element(rest)?;
    if tag != SEQUENCE {
        return None;
    }
    let (t1, before, after) = element(validity)?;
    let (t2, after, _) = element(after)?;
    Some(Validity {
        not_before: time(t1, before)?,
        not_after: time(t2, after)?,
    })
}

/// UTCTime (`YYMMDDHHMMSSZ`) or GeneralizedTime (`YYYYMMDDHHMMSSZ`), as Unix seconds.
fn time(tag: u8, text: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(text).ok()?.strip_suffix('Z')?;
    let num = |a: usize, b: usize| -> Option<i64> { s.get(a..b)?.parse().ok() };
    let (year, rest) = match (tag, s.len()) {
        // RFC 5280: a two-digit year of 50 or more is 19xx
        (0x17, 12) => {
            let yy = num(0, 2)?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, 2)
        }
        (0x18, 14) => (num(0, 4)?, 4),
        _ => return None,
    };
    let (month, day) = (num(rest, rest + 2)?, num(rest + 2, rest + 4)?);
    let (h, m, sec) = (
        num(rest + 4, rest + 6)?,
        num(rest + 6, rest + 8)?,
        num(rest + 8, rest + 10)?,
    );
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || h > 23 || m > 59 || sec > 60 {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86400 + h * 3600 + m * 60 + sec)
}

/// Days since 1970-01-01 of a Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_dates_of_a_generated_certificate_read_back() {
        let mut params = rcgen::CertificateParams::new(vec!["kariz.example.com".into()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2026, 12, 18);
        params.not_after = rcgen::date_time_ymd(2027, 3, 18);
        let key = rcgen::KeyPair::generate().unwrap();
        let pem = params.self_signed(&key).unwrap().pem();
        let v = validity(&pem).unwrap();
        assert_eq!(v.not_before, 1_797_552_000, "2026-12-18 00:00 UTC");
        assert_eq!(v.not_after, 1_805_328_000, "2027-03-18 00:00 UTC");
        // a chain: the first certificate is the one read
        let chain = format!(
            "{pem}{}",
            rcgen::CertificateParams::new(vec!["x".into()])
                .unwrap()
                .self_signed(&key)
                .unwrap()
                .pem()
        );
        assert_eq!(validity(&chain), Some(v));
    }

    #[test]
    fn both_time_forms_and_their_limits_are_read() {
        assert_eq!(time(0x17, b"700101000000Z"), Some(0));
        assert_eq!(time(0x17, b"491231235959Z"), Some(2_524_607_999));
        assert_eq!(time(0x18, b"20270318000000Z"), Some(1_805_328_000));
        assert_eq!(time(0x17, b"271318000000Z"), None, "month 13");
        assert_eq!(time(0x17, b"2703180000Z"), None, "too short");
        assert_eq!(time(0x18, b"20270318000000"), None, "no Z");
    }

    #[test]
    fn anything_else_is_none() {
        assert_eq!(validity(""), None);
        assert_eq!(
            validity("-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----"),
            None
        );
        assert_eq!(
            validity("-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----"),
            None,
            "an empty sequence"
        );
        assert_eq!(
            element(&[0x30, 0x85, 0, 0, 0, 0, 1]),
            None,
            "a length of 5 bytes"
        );
        assert_eq!(element(&[0x30, 0x05, 1]), None, "shorter than it says");
    }
}
