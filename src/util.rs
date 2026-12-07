//! Small shared helpers: logging, response builders, ids, query parsing.

use bytes::Bytes;
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Empty, Full};
use hyper::{header, Response, StatusCode};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type Result<T, E = BoxError> = std::result::Result<T, E>;
/// Body type for every response we produce (static JSON or a proxied stream).
pub type RespBody = UnsyncBoxBody<Bytes, BoxError>;

pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `2026-01-31T08:05:09Z`
pub fn rfc3339(unix: u64) -> String {
    // Days to civil date (Howard Hinnant's algorithm, years from March).
    let (days, s) = (unix / 86400 + 719_468, unix % 86400);
    let (era, doe) = (days / 146_097, days % 146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (
        doy - (153 * mp + 2) / 5 + 1,
        if mp < 10 { mp + 3 } else { mp - 9 },
    );
    let y = yoe + era * 400 + u64::from(m <= 2);
    let (h, min, sec) = (s / 3600, s / 60 % 60, s % 60);
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{sec:02}Z")
}

#[macro_export]
macro_rules! info {
    ($($arg:tt)*) => { eprintln!("{} INFO  {}", $crate::util::unix_now(), format_args!($($arg)*)) };
}
#[macro_export]
macro_rules! warn {
    ($($arg:tt)*) => { eprintln!("{} WARN  {}", $crate::util::unix_now(), format_args!($($arg)*)) };
}
#[macro_export]
macro_rules! error {
    ($($arg:tt)*) => { eprintln!("{} ERROR {}", $crate::util::unix_now(), format_args!($($arg)*)) };
}

/// At most one log line per second per call site; returns how many were
/// suppressed since the last allowed line. Keeps unauthenticated clients
/// from turning stderr into a CPU/IO sink.
pub fn log_gate(
    last: &std::sync::atomic::AtomicU64,
    dropped: &std::sync::atomic::AtomicU64,
) -> Option<u64> {
    use std::sync::atomic::Ordering::Relaxed;
    let now = unix_now();
    let prev = last.load(Relaxed);
    if now != prev && last.compare_exchange(prev, now, Relaxed, Relaxed).is_ok() {
        Some(dropped.swap(0, Relaxed))
    } else {
        dropped.fetch_add(1, Relaxed);
        None
    }
}

pub fn err(msg: impl Into<String>) -> BoxError {
    msg.into().into()
}

pub fn full(b: impl Into<Bytes>) -> RespBody {
    Full::new(b.into())
        .map_err(|never| match never {})
        .boxed_unsync()
}

pub fn empty() -> RespBody {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed_unsync()
}

pub fn json_response(
    status: StatusCode,
    content_type: &'static str,
    v: &serde_json::Value,
) -> Response<RespBody> {
    let body = serde_json::to_vec(v).unwrap_or_default();
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type)
        .body(full(body))
        .expect("valid response")
}

pub fn text_response(status: StatusCode, text: &'static str) -> Response<RespBody> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain")
        .body(full(text))
        .expect("valid response")
}

/// Random RFC 4122 v4 UUID using the OS CSPRNG (via ring).
pub fn new_uuid() -> String {
    use ring::rand::SecureRandom;
    let mut b = [0u8; 16];
    ring::rand::SystemRandom::new()
        .fill(&mut b)
        .expect("system rng");
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// application/x-www-form-urlencoded decoding (`+` => space, `%XX`).
pub fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => match (hex_val(b[i + 1]), hex_val(b[i + 2])) {
                (Some(h), Some(l)) => {
                    out.push(h << 4 | l);
                    i += 2;
                }
                _ => out.push(b'%'),
            },
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// application/x-www-form-urlencoded, also valid as a query string.
pub fn form(params: &[(&str, &str)]) -> String {
    let pair = |(k, v): &(&str, &str)| format!("{}={}", url_encode(k), url_encode(v));
    params.iter().map(pair).collect::<Vec<_>>().join("&")
}

pub fn query_params(q: Option<&str>) -> Vec<(String, String)> {
    q.unwrap_or("")
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| match p.split_once('=') {
            Some((k, v)) => (percent_decode(k), percent_decode(v)),
            None => (percent_decode(p), String::new()),
        })
        .collect()
}

pub fn query_get<'a>(params: &'a [(String, String)], key: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode() {
        assert_eq!(
            percent_decode("userName%20eq%20%22a%40b.com%22"),
            "userName eq \"a@b.com\""
        );
        assert_eq!(percent_decode("a+b%"), "a b%");
        assert_eq!(percent_decode("%4"), "%4");
        let odd = "a b&c=d/é+%";
        assert_eq!(
            query_params(Some(&form(&[(odd, odd)]))),
            [(odd.into(), odd.into())]
        );
    }

    #[test]
    fn timestamps() {
        for (t, s) in [
            (0, "1970-01-01T00:00:00Z"),
            (951_782_399, "2000-02-28T23:59:59Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (1_709_251_200, "2024-03-01T00:00:00Z"),
            (1_798_761_599, "2026-12-31T23:59:59Z"),
        ] {
            assert_eq!(rfc3339(t), s);
        }
    }

    #[test]
    fn uuid_shape() {
        let u = new_uuid();
        assert_eq!(u.len(), 36);
        assert_eq!(&u[14..15], "4");
    }
}
