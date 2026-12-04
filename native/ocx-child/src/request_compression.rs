//! Negotiated, independent zstd frames with a nonblocking process-wide preparation budget.
use crate::http_wire::{BodyFraming, HttpRequestHead};
use std::collections::BTreeSet;
use std::io::{self, Read};
use std::sync::Mutex;

pub(crate) fn advertised(headers: &[(String, String)]) -> bool {
    let mut values = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("x-opencodex-link-home-features"));
    let Some((_, value)) = values.next() else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }
    let mut features = BTreeSet::new();
    for id in value.split(',') {
        if id.len() > 80
            || !id.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b))
            || !features.insert(id)
            || features.len() > 64
        {
            return false;
        }
    }
    features.contains("link-request-zstd/1")
}
const MIB: usize = 1024 * 1024;
static PREPARING: Mutex<usize> = Mutex::new(0);
struct Reservation(usize);
impl Drop for Reservation {
    fn drop(&mut self) {
        *PREPARING.lock().unwrap_or_else(|e| e.into_inner()) -= self.0;
    }
}
pub(crate) struct Prepared {
    pub(crate) bytes: Vec<u8>,
    pub(crate) compressed: bool,
    _reservation: Reservation,
}
pub(crate) fn prepare(
    reader: &mut impl Read,
    req: &HttpRequestHead,
    framing: BodyFraming,
    enabled: bool,
) -> io::Result<Option<Prepared>> {
    let BodyFraming::ContentLength(length) = framing else {
        return Ok(None);
    };
    if !enabled
        || req.method != "POST"
        || req.header("content-encoding").is_some()
        || !matches!(
            req.path.as_str(),
            "/v1/responses" | "/v1/responses/compact" | "/v1/messages" | "/v1/chat/completions"
        )
        || !(1025..=16_777_216).contains(&length)
    {
        return Ok(None);
    }
    let len = length as usize;
    // Source, bounded output, and room for the one-shot level-3 compressor's context.
    let amount = 2 * len + 4 * MIB;
    {
        let Ok(mut used) = PREPARING.try_lock() else {
            return Ok(None);
        };
        if *used + amount > 128 * MIB {
            return Ok(None);
        }
        *used += amount;
    }
    let reservation = Reservation(amount);
    let mut raw = vec![0; len];
    reader.read_exact(&mut raw)?;
    let mut encoded = vec![0; len - 1];
    if let Ok(size) = zstd::bulk::compress_to_buffer(&raw, &mut encoded, 3)
        && size > 0
        && len <= (8 * MIB).max(size * 200)
    {
        encoded.truncate(size);
        return Ok(Some(Prepared {
            bytes: encoded,
            compressed: true,
            _reservation: reservation,
        }));
    }
    Ok(Some(Prepared {
        bytes: raw,
        compressed: false,
        _reservation: reservation,
    }))
}
