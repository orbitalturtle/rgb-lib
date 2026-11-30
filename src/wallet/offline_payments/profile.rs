//! Receive profile (§4.2) and its BIP321 URI encoding.

use bdk_wallet::bitcoin::{constants::genesis_block, secp256k1::PublicKey};
use bitcoin_silent_payments::send::SpCode;

use super::*;
use crate::wallet::silent_payments::SilentPaymentPubkeys;

/// BIP321 query parameter carrying a profile.
pub const URI_PARAM: &str = "rgbop";
/// Version byte of a profile encoded in a URI.
const URI_PROFILE_VERSION: u8 = 1;
/// Chains, indexed by their byte in a profile encoded in a URI.
const CHAINS: [BdkNetwork; 5] = [
    BdkNetwork::Bitcoin,
    BdkNetwork::Testnet,
    BdkNetwork::Testnet4,
    BdkNetwork::Signet,
    BdkNetwork::Regtest,
];

/// The published, reusable receive profile of a wallet. Field order is the canonical order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfflineProfile {
    /// Protocol identifier
    pub protocol: String,
    /// Hash of the chain genesis block
    pub genesis: String,
    /// Silent payment address
    pub address: String,
    /// Silent payment scan public key (hex)
    pub scan: String,
    /// Silent payment spend public key (hex)
    pub spend: String,
    /// URLs of the proxies storing the proofs (one or two)
    pub proxies: Vec<String>,
    /// Bitcoin amount (in sats) sent along with the assets
    pub recipient_sats: u64,
}

/// A profile after validation, with its chain and keys parsed.
#[derive(Clone, Debug)]
pub(crate) struct ValidProfile {
    pub(crate) profile: OfflineProfile,
    pub(crate) network: BdkNetwork,
    pub(crate) pubkeys: SilentPaymentPubkeys,
}

fn invalid(details: impl ToString) -> Error {
    Error::InvalidOfflineProfile {
        details: details.to_string(),
    }
}

/// Encode a version 0 silent payment address.
fn sp_address(scan: PublicKey, spend: PublicKey, network: BdkNetwork) -> String {
    // all the public test networks share an HRP, and the crate's compat layer panics on testnet4
    let network = match network {
        BdkNetwork::Testnet4 => BdkNetwork::Testnet,
        n => n,
    };
    SpCode::new_v0_v32(scan, spend, network).to_string()
}

fn network_from_genesis(genesis: &str) -> Option<BdkNetwork> {
    CHAINS
        .into_iter()
        .find(|n| genesis_block(*n).block_hash().to_string() == genesis)
}

fn parse_pubkey(s: &str, what: &str) -> Result<PublicKey, Error> {
    // compressed SEC1 only (from_slice also accepts 65-byte keys, excluded by the length check)
    let bytes = hex_exact(s, 33, what).map_err(invalid)?;
    PublicKey::from_slice(&bytes).map_err(|e| invalid(format!("{what}: {e}")))
}

/// Check a proxy URL. Public endpoints must use HTTPS: plain HTTP is accepted only for loopback
/// hosts, for regtest.
pub(crate) fn check_proxy_url(s: &str) -> Result<Url, Error> {
    let err = |m: &str| invalid(format!("proxy {s}: {m}"));
    if !is_printable_ascii(s) {
        return Err(err("non-ASCII URL"));
    }
    let u = Url::parse(s).map_err(|e| err(&e.to_string()))?;
    if !u.username().is_empty() || u.password().is_some() {
        return Err(err("user information not allowed"));
    }
    if u.fragment().is_some() {
        return Err(err("fragment not allowed"));
    }
    let loopback = match u.host() {
        Some(url::Host::Domain(d)) => d == "localhost",
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => return Err(err("missing host")),
    };
    match u.scheme() {
        "https" => {}
        "http" if loopback => {}
        _ => return Err(err("must use https")),
    }
    Ok(u)
}

impl OfflineProfile {
    pub(crate) fn new(
        pubkeys: SilentPaymentPubkeys,
        network: BdkNetwork,
        proxies: Vec<String>,
        recipient_sats: u64,
    ) -> Self {
        let SilentPaymentPubkeys { scan, spend } = pubkeys;
        Self {
            protocol: OFFLINE_PROTOCOL.to_string(),
            genesis: genesis_block(network).block_hash().to_string(),
            address: sp_address(scan, spend, network),
            scan: hex::encode(scan.serialize()),
            spend: hex::encode(spend.serialize()),
            proxies,
            recipient_sats,
        }
    }

    /// Validate every field (§4.2). The caller is responsible for having obtained the profile
    /// through an authenticated channel (§3).
    pub(crate) fn validate(&self) -> Result<ValidProfile, Error> {
        for s in [
            &self.protocol,
            &self.genesis,
            &self.address,
            &self.scan,
            &self.spend,
        ] {
            if !is_printable_ascii(s) {
                return Err(invalid("non-printable characters"));
            }
        }
        if self.protocol != OFFLINE_PROTOCOL {
            return Err(invalid(format!("unsupported protocol {}", self.protocol)));
        }
        hex_exact(&self.genesis, 32, "genesis").map_err(invalid)?;
        let network =
            network_from_genesis(&self.genesis).ok_or_else(|| invalid("unknown chain genesis"))?;
        let scan = parse_pubkey(&self.scan, "scan")?;
        let spend = parse_pubkey(&self.spend, "spend")?;
        if self.address != self.address.to_lowercase() {
            return Err(invalid("address must be lowercase"));
        }
        let code: SpCode = self
            .address
            .parse()
            .map_err(|e| invalid(format!("address: {e}")))?;
        if code.version() != 0
            || code.keys.scan.serialize() != scan.serialize()
            || code.keys.spend.serialize() != spend.serialize()
        {
            return Err(invalid("address does not encode the profile keys"));
        }
        // the HRP only distinguishes mainnet / test networks / regtest: the genesis picks the chain
        if sp_address(scan, spend, network) != self.address {
            return Err(invalid("address prefix does not match the genesis chain"));
        }
        if self.proxies.is_empty() || self.proxies.len() > 2 {
            return Err(invalid("one or two proxies required"));
        }
        if self.proxies.len() == 2 && self.proxies[0] == self.proxies[1] {
            return Err(invalid("proxies must be distinct"));
        }
        for p in &self.proxies {
            check_proxy_url(p)?;
        }
        if self.recipient_sats < MIN_RECIPIENT_SATS {
            return Err(invalid(format!(
                "recipient_sats below {MIN_RECIPIENT_SATS}"
            )));
        }
        Ok(ValidProfile {
            profile: self.clone(),
            network,
            pubkeys: SilentPaymentPubkeys { scan, spend },
        })
    }

    /// Canonical JSON serialization (declared field order, no whitespace). Only printable ASCII is
    /// allowed in fields, so serde_json's escaping is the canonical one.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("serializable")
    }

    /// Parse and validate a profile serialized with [`Self::to_json`].
    pub fn from_json(json: &str) -> Result<Self, Error> {
        let profile: Self = serde_json::from_str(json).map_err(invalid)?;
        profile.validate()?;
        Ok(profile)
    }

    /// Encode the profile as a BIP321 URI, as published under a BIP353 name. The `rgbop`
    /// parameter is `base64url(version || chain || recipient_sats (u64 BE) || scan || spend ||
    /// (url length (u8) || url)*)`, the other fields being derived from these. The profile's
    /// address is deliberately not published as `sp`: an ordinary wallet could pay plain BTC to it.
    pub fn to_uri(&self) -> Result<String, Error> {
        let vp = self.validate()?;
        let chain = CHAINS
            .iter()
            .position(|n| *n == vp.network)
            .ok_or_else(|| invalid("unsupported chain"))?;
        let mut out = vec![URI_PROFILE_VERSION, chain as u8];
        out.extend(self.recipient_sats.to_be_bytes());
        out.extend(vp.pubkeys.scan.serialize());
        out.extend(vp.pubkeys.spend.serialize());
        for url in &self.proxies {
            let len = u8::try_from(url.len()).map_err(|_| invalid("proxy URL too long"))?;
            out.push(len);
            out.extend(url.as_bytes());
        }
        Ok(format!(
            "bitcoin:?{URI_PARAM}={}",
            general_purpose::URL_SAFE_NO_PAD.encode(out)
        ))
    }

    /// Extract and validate the profile in a BIP321 URI. Other payment instructions are ignored,
    /// except for required (`req-`) ones.
    pub fn from_uri(uri: &str) -> Result<Self, Error> {
        if !is_bitcoin_uri(uri.as_bytes()) {
            return Err(invalid("not a bitcoin: URI"));
        }
        let query = uri.split_once('?').map_or("", |(_, q)| q);
        let mut payload = None;
        for pair in query.split('&') {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            let key = key.to_ascii_lowercase();
            if key.starts_with("req-") {
                return Err(invalid(format!("unsupported required parameter {key}")));
            }
            if key == URI_PARAM && payload.replace(value).is_some() {
                return Err(invalid(format!("duplicate {URI_PARAM} parameter")));
            }
        }
        let payload = payload.ok_or_else(|| invalid(format!("no {URI_PARAM} parameter")))?;
        // the engine refuses padding and non-zero trailing bits
        let bytes = general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(invalid)?;
        Self::from_uri_payload(&bytes)
    }

    fn from_uri_payload(bytes: &[u8]) -> Result<Self, Error> {
        let mut rest = bytes;
        let mut take = |n: usize| {
            let (head, tail) = rest
                .split_at_checked(n)
                .ok_or_else(|| invalid("truncated profile"))?;
            rest = tail;
            Ok::<_, Error>(head)
        };
        let version = take(1)?[0];
        if version != URI_PROFILE_VERSION {
            return Err(invalid(format!("unsupported profile version {version}")));
        }
        let network = *CHAINS
            .get(take(1)?[0] as usize)
            .ok_or_else(|| invalid("unknown chain"))?;
        let recipient_sats = u64::from_be_bytes(take(8)?.try_into().expect("8 bytes"));
        let scan = PublicKey::from_slice(take(33)?).map_err(invalid)?;
        let spend = PublicKey::from_slice(take(33)?).map_err(invalid)?;
        let mut proxies = vec![];
        while let Ok(len) = take(1) {
            let url = take(len[0] as usize)?;
            proxies.push(String::from_utf8(url.to_vec()).map_err(invalid)?);
        }
        let pubkeys = SilentPaymentPubkeys { scan, spend };
        let profile = Self::new(pubkeys, network, proxies, recipient_sats);
        profile.validate()?;
        Ok(profile)
    }
}

/// Whether a TXT record is a BIP321 URI (case-insensitive scheme).
pub(crate) fn is_bitcoin_uri(txt: &[u8]) -> bool {
    txt.get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"bitcoin:"))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    use bdk_wallet::bitcoin::secp256k1::{SecretKey, rand::thread_rng};

    pub(crate) fn pubkeys() -> SilentPaymentPubkeys {
        let secp = Secp256k1::new();
        let key = || SecretKey::new(&mut thread_rng()).public_key(&secp);
        SilentPaymentPubkeys {
            scan: key(),
            spend: key(),
        }
    }

    fn profile(network: BdkNetwork, proxies: Vec<&str>) -> OfflineProfile {
        let proxies = proxies.into_iter().map(String::from).collect();
        OfflineProfile::new(pubkeys(), network, proxies, 20_000)
    }

    fn regtest() -> OfflineProfile {
        profile(BdkNetwork::Regtest, vec!["http://127.0.0.1:3000/json-rpc"])
    }

    #[test]
    fn json_roundtrip() {
        let p = regtest();
        let v = p.validate().unwrap();
        assert_eq!(v.network, BdkNetwork::Regtest);
        assert!(p.address.starts_with("sprt1q"));
        assert_eq!(OfflineProfile::from_json(&p.to_json()).unwrap(), p);
        let mut json: serde_json::Value = serde_json::from_str(&p.to_json()).unwrap();
        json["extra"] = 1.into();
        assert!(OfflineProfile::from_json(&json.to_string()).is_err());
    }

    #[test]
    fn all_networks() {
        for (network, hrp) in [
            (BdkNetwork::Bitcoin, "sp1q"),
            (BdkNetwork::Testnet, "tsp1q"),
            (BdkNetwork::Testnet4, "tsp1q"),
            (BdkNetwork::Signet, "tsp1q"),
            (BdkNetwork::Regtest, "sprt1q"),
        ] {
            let p = profile(network, vec!["https://proxy.example.com/json-rpc"]);
            assert!(p.address.starts_with(hrp));
            assert_eq!(p.validate().unwrap().network, network);
            assert_eq!(OfflineProfile::from_uri(&p.to_uri().unwrap()).unwrap(), p);
        }
    }

    #[test]
    fn invalid_profiles() {
        let p = regtest();
        let check = |q: OfflineProfile, why: &str| {
            let res = q.validate();
            assert!(
                matches!(res, Err(Error::InvalidOfflineProfile { .. })),
                "{why}"
            );
        };
        check(
            OfflineProfile {
                recipient_sats: MIN_RECIPIENT_SATS - 1,
                ..p.clone()
            },
            "recipient_sats",
        );
        check(
            OfflineProfile {
                proxies: vec!["http://proxy.example.com/json-rpc".into()],
                ..p.clone()
            },
            "plain http to a public host",
        );
        check(
            OfflineProfile {
                proxies: vec![p.proxies[0].clone(), p.proxies[0].clone()],
                ..p.clone()
            },
            "duplicate proxies",
        );
        check(
            OfflineProfile {
                proxies: vec![],
                ..p.clone()
            },
            "no proxies",
        );
        check(
            OfflineProfile {
                spend: p.scan.clone(),
                ..p.clone()
            },
            "address/key mismatch",
        );
        check(
            OfflineProfile {
                genesis: genesis_block(BdkNetwork::Bitcoin).block_hash().to_string(),
                ..p.clone()
            },
            "regtest address on the mainnet genesis",
        );
        check(
            OfflineProfile {
                protocol: s!("rgb-offline-proxy/0"),
                ..p
            },
            "protocol",
        );
    }

    #[test]
    fn uri_with_other_instructions() {
        let p = regtest();
        let uri = p.to_uri().unwrap();
        let value = uri.split_once('=').unwrap().1;
        let mixed = format!("BITCOIN:?lno=lno1abc&RGBOP={value}&label=x");
        assert_eq!(OfflineProfile::from_uri(&mixed).unwrap(), p);
        for bad in [
            format!("{uri}&req-new=1"),
            format!("{uri}&rgbop={value}"),
            s!("bitcoin:?sp=sp1abc"),
            format!("lightning:?rgbop={value}"),
        ] {
            assert!(OfflineProfile::from_uri(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn invalid_uri_payloads() {
        let p = profile(
            BdkNetwork::Regtest,
            vec![
                "http://127.0.0.1:3000/json-rpc",
                "http://127.0.0.1:3001/json-rpc",
            ],
        );
        let uri = p.to_uri().unwrap();
        let good = general_purpose::URL_SAFE_NO_PAD
            .decode(uri.split_once('=').unwrap().1)
            .unwrap();
        // a cut right after the first URL is a valid single-proxy profile
        let one_proxy = 76 + 1 + good[76] as usize;
        for n in 0..good.len() {
            let res = OfflineProfile::from_uri_payload(&good[..n]);
            assert_eq!(res.is_ok(), n == one_proxy, "{n}");
        }
        let with = |i: usize, b: u8| {
            let mut v = good.clone();
            v[i] = b;
            v
        };
        assert!(
            OfflineProfile::from_uri_payload(&with(0, 2)).is_err(),
            "version"
        );
        assert!(
            OfflineProfile::from_uri_payload(&with(1, 5)).is_err(),
            "chain"
        );
        assert!(
            OfflineProfile::from_uri_payload(&with(10, 4)).is_err(),
            "scan key"
        );
        let mut low = good.clone();
        low[2..10].copy_from_slice(&1u64.to_be_bytes());
        assert!(
            OfflineProfile::from_uri_payload(&low).is_err(),
            "recipient_sats"
        );
    }

    #[test]
    fn proxy_urls() {
        for ok in [
            "https://proxy.example.com/json-rpc",
            "http://localhost:3000/json-rpc",
            "http://127.0.0.1:3000/json-rpc",
            "http://[::1]:3000/json-rpc",
        ] {
            assert!(check_proxy_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://proxy.example.com/json-rpc",
            "https://user:pw@proxy.example.com/json-rpc",
            "https://proxy.example.com/json-rpc#x",
            "rpc://127.0.0.1:3000/json-rpc",
            "https://prøxy.example.com",
        ] {
            assert!(check_proxy_url(bad).is_err(), "{bad}");
        }
    }
}
