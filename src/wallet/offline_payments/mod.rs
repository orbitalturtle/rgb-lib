//! Offline payments, experimental and limited to regtest.
//!
//! An implementation of [Offline RGB Payments with Silent Payments and RGB Proxy
//! Storage](https://gist.github.com/borismaxi/fc6938c813ebafd80aa21bf972fdccaf), adapted to the
//! RGB proxy protocol v1.0. A recipient publishes a reusable [`OfflineProfile`]; payers pay it with
//! a silent payment and leave the encrypted proof on the profile's proxies before broadcasting;
//! the recipient, possibly offline until then, finds the payment on chain and fetches the proof.
//!
//! Section numbers in comments (§N) refer to the specification.

use super::*;

pub(crate) mod envelope;
#[cfg(feature = "bip353")]
pub mod names;
pub(crate) mod package;
pub mod payer;
pub mod profile;
pub mod receiver;
pub(crate) mod signatures;

#[cfg(feature = "bip353")]
pub use names::{OfflineProfileResolution, resolve_offline_name};
pub use payer::OfflinePaymentSent;
pub use profile::OfflineProfile;
pub use receiver::OfflinePayment;

/// Application protocol identifier. The specification's `rgb-offline-proxy/0` is bumped because
/// the proxy exchange, key schedule and RGB format all differ from it.
pub(crate) const OFFLINE_PROTOCOL: &str = "rgb-offline-proxy/1";

/// Minimum `recipient_sats` (§4.2).
pub const MIN_RECIPIENT_SATS: u64 = 10_000;

/// Maximum plaintext package size (§7).
const MAX_PACKAGE_SIZE: usize = 2_097_152;

fn invalid_proof(details: impl ToString) -> Error {
    Error::InvalidOfflineProof {
        details: details.to_string(),
    }
}

/// Whether every char is printable ASCII (0x20..=0x7e).
fn is_printable_ascii(s: &str) -> bool {
    s.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

/// Decode a lowercase, unprefixed hex string of any (even) length.
fn hex_lower(s: &str, what: &str) -> Result<Vec<u8>, String> {
    if !s
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(format!("{what}: not lowercase hex"));
    }
    hex::decode(s).map_err(|e| format!("{what}: {e}"))
}

/// Decode a lowercase, unprefixed hex string of exactly `len` bytes.
fn hex_exact(s: &str, len: usize, what: &str) -> Result<Vec<u8>, String> {
    if s.len() != len * 2 {
        return Err(format!(
            "{what}: expected {} hex chars, got {}",
            len * 2,
            s.len()
        ));
    }
    hex_lower(s, what)
}
