//! BIP353 human-readable names pointing at an offline payment profile.
//!
//! `alice@example.com` resolves to the TXT record `alice.user._bitcoin-payment.example.com`, which
//! holds the BIP321 URI of the profile (see [`OfflineProfile::to_uri`]). Names are parsed and
//! resolved with `bitcoin-payment-instructions`, which validates DNSSEC locally up to the root:
//! the recursive DNS resolver is only used for transport and can't forge records, but it learns
//! which name is looked up.

use std::net::SocketAddr;

use bitcoin_payment_instructions::{
    dns_resolver::DNSHrnResolver,
    hrn_resolution::{HrnResolution, HrnResolver, HumanReadableName},
};

use super::*;

/// Longest character-string in a TXT record.
const TXT_CHUNK: usize = 255;
/// Time allowed to resolve a name, which the resolver doesn't bound itself.
const DNS_TIMEOUT: Duration = Duration::from_secs(20);

/// An offline payment profile resolved from a BIP353 name.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "camel_case", serde(rename_all = "camelCase"))]
pub struct OfflineProfileResolution {
    /// The resolved profile
    pub profile: OfflineProfile,
    /// The BIP321 URI the name points to
    pub uri: String,
    /// RFC 9102 DNSSEC proof of the record, as evidence of what the name pointed to
    pub dnssec_proof: Vec<u8>,
}

fn name_error(details: impl ToString) -> Error {
    Error::NameResolution {
        details: details.to_string(),
    }
}

/// Parse `user@domain`, with or without the `₿` prefix. Names compare as DNS does (lowercase);
/// non-ASCII names (homographs) are refused: they must be given in punycode.
fn parse_name(name: &str) -> Result<HumanReadableName, Error> {
    HumanReadableName::from_encoded(&name.to_lowercase())
        .map_err(|()| name_error(format!("{name}: invalid name")))
}

/// Absolute DNS name of the TXT record of a name.
fn dns_name(hrn: &HumanReadableName) -> String {
    format!("{}.user._bitcoin-payment.{}.", hrn.user(), hrn.domain())
}

/// Resolve a BIP353 `name` (`user@domain`) to the offline payment profile it points to, using the
/// recursive DNS resolver at `dns_resolver` (e.g. `8.8.8.8:53`) over TCP and validating DNSSEC
/// locally.
pub fn resolve_offline_name(
    name: &str,
    dns_resolver: &str,
) -> Result<OfflineProfileResolution, Error> {
    let hrn = parse_name(name)?;
    let dns: SocketAddr = dns_resolver
        .parse()
        .map_err(|e| name_error(format!("DNS resolver {dns_resolver}: {e}")))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let resolver = DNSHrnResolver(dns);
    let lookup = resolver.resolve_hrn(&hrn);
    let resolution = runtime
        .block_on(async { tokio::time::timeout(DNS_TIMEOUT, lookup).await })
        .map_err(|_| name_error(format!("{name}: DNS lookup timed out")))?
        .map_err(|e| name_error(format!("{name}: {e}")))?;
    let (uri, proof) = match resolution {
        HrnResolution::DNSSEC { proof, result } => (result, proof),
        HrnResolution::LNURLPay { .. } => {
            return Err(name_error(format!("{name}: unexpected LNURL resolution")));
        }
    };
    let profile = OfflineProfile::from_uri(&uri)?;
    Ok(OfflineProfileResolution {
        profile,
        uri,
        dnssec_proof: proof.ok_or_else(|| name_error(format!("{name}: no DNSSEC proof")))?,
    })
}

impl OfflineProfile {
    /// The zone file line publishing the profile under the BIP353 `name` (`user@domain`), with the
    /// given `ttl` in seconds. The record must be in a DNSSEC-signed zone.
    pub fn txt_record(&self, name: &str, ttl: u32) -> Result<String, Error> {
        let hrn = parse_name(name)?;
        Ok(txt_record(&dns_name(&hrn), &self.to_uri()?, ttl))
    }
}

/// A TXT record line, split in character-strings of at most 255 bytes. Base64url and the URI
/// syntax need no escaping inside quotes.
fn txt_record(dns_name: &str, uri: &str, ttl: u32) -> String {
    let chunks: Vec<String> = uri
        .as_bytes()
        .chunks(TXT_CHUNK)
        .map(|c| format!("\"{}\"", String::from_utf8_lossy(c)))
        .collect();
    format!("{dns_name} {ttl} IN TXT {}", chunks.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        let hrn = parse_name("₿Alice@Example.com").unwrap();
        assert_eq!(hrn, parse_name("alice@example.com").unwrap());
        assert_eq!(dns_name(&hrn), "alice.user._bitcoin-payment.example.com.");
        for bad in [
            "alice",
            "@example.com",
            "alice@",
            "a@b@example.com",
            "al ice@example.com",
            "*@example.com",
            "аlice@example.com", // Cyrillic
        ] {
            assert!(parse_name(bad).is_err(), "{bad}");
        }
        let long = vec!["a".repeat(60); 4].join(".");
        assert!(parse_name(&format!("alice@{long}.com")).is_err());
        assert_matches!(
            resolve_offline_name("alice", "8.8.8.8:53"),
            Err(Error::NameResolution { .. })
        );
        assert_matches!(
            resolve_offline_name("alice@example.com", "not an address"),
            Err(Error::NameResolution { .. })
        );
    }

    #[test]
    fn record_chunks() {
        let uri = format!("bitcoin:?rgbop={}", "A".repeat(400));
        let rec = txt_record("alice.user._bitcoin-payment.example.com.", &uri, 300);
        let parts: Vec<&str> = rec.split('"').skip(1).step_by(2).collect();
        assert!(rec.starts_with("alice.user._bitcoin-payment.example.com. 300 IN TXT \""));
        assert_eq!(parts.len(), 2);
        assert!(parts.iter().all(|p| p.len() <= TXT_CHUNK));
        assert_eq!(parts.concat(), uri);
    }

    /// Resolves the BIP author's public name over real DNS: it isn't an RGB profile.
    #[test]
    #[ignore = "needs internet access"]
    fn live_dnssec() {
        let res = resolve_offline_name("₿matt@mattcorallo.com", "8.8.8.8:53");
        let err = res.unwrap_err().to_string();
        assert!(err.contains("no rgbop parameter"), "{err}");
        // a name in an unsigned zone doesn't resolve
        assert_matches!(
            resolve_offline_name("matt@google.com", "8.8.8.8:53"),
            Err(Error::NameResolution { .. })
        );
    }
}
