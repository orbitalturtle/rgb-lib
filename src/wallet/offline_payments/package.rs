//! Plaintext package (§7), carrying the proof of a payment.

use bdk_wallet::bitcoin::consensus::{deserialize, serialize};

use super::*;

/// RGB format identifier: the rgb-ops version the consignments are serialized with.
const RGB_FORMAT: &str = "rgb-0.11.2-rc.2";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Package {
    pub(crate) protocol: String,
    pub(crate) genesis: String,
    pub(crate) txid: String,
    pub(crate) vout: u32,
    pub(crate) script: String,
    pub(crate) contract: String,
    pub(crate) amount: u64,
    pub(crate) blinding: u64,
    pub(crate) format: String,
    pub(crate) consignment: String,
    pub(crate) raw_tx: String,
}

/// A package whose encodings are valid, with its binary fields decoded.
pub(crate) struct DecodedPackage {
    pub(crate) package: Package,
    pub(crate) contract_id: ContractId,
    pub(crate) script: ScriptBuf,
    pub(crate) consignment_bytes: Vec<u8>,
    pub(crate) consignment: RgbTransfer,
    pub(crate) raw_tx: BdkTransaction,
}

/// Parse a canonical contract identifier (`rgb:` + Baid64, 52 chars, no checksum), refusing any
/// other spelling an RGB parser would accept.
fn parse_contract_id(s: &str) -> Result<ContractId, Error> {
    let bad = || invalid_proof(format!("non-canonical contract ID {s}"));
    let cid = ContractId::from_str(s).map_err(|_| bad())?;
    if cid.to_string() != s || s.len() != 52 {
        return Err(bad());
    }
    Ok(cid)
}

/// Serialize a transfer as the binary container (prefix + magic + strict body).
fn consignment_to_bytes(c: &RgbTransfer) -> Vec<u8> {
    let mut out = vec![];
    c.save(&mut out).expect("writing to a vec");
    out
}

/// Parse a binary transfer container, refusing trailing or non-canonical bytes.
fn consignment_from_bytes(bytes: &[u8]) -> Result<RgbTransfer, Error> {
    let c = RgbTransfer::load(bytes).map_err(|e| invalid_proof(format!("consignment: {e}")))?;
    if consignment_to_bytes(&c) != bytes {
        return Err(invalid_proof(
            "consignment has trailing or non-canonical bytes",
        ));
    }
    Ok(c)
}

/// Parse a JSON object strictly: UTF-8 without BOM, exactly the struct's fields (missing, unknown
/// and duplicate fields are refused by the serde derive with `deny_unknown_fields`), integers only
/// as plain unsigned decimals (serde_json refuses signs, fractions, exponents and leading zeros
/// when deserializing into unsigned integers).
fn parse_strict_json<T: serde::de::DeserializeOwned>(bytes: &[u8], what: &str) -> Result<T, Error> {
    if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        return Err(invalid_proof(format!("{what}: BOM not allowed")));
    }
    serde_json::from_slice(bytes).map_err(|e| invalid_proof(format!("{what}: {e}")))
}

/// Decode standard Base64 with padding and no whitespace, refusing non-canonical encodings.
fn base64_strict(s: &str, what: &str) -> Result<Vec<u8>, String> {
    let bytes = general_purpose::STANDARD
        .decode(s)
        .map_err(|e| format!("{what}: {e}"))?;
    if general_purpose::STANDARD.encode(&bytes) != s {
        return Err(format!("{what}: non-canonical base64"));
    }
    Ok(bytes)
}

impl Package {
    pub(crate) fn new(
        genesis: &str,
        tx: &BdkTransaction,
        vout: u32,
        script: &ScriptBuf,
        contract_id: &ContractId,
        amount: u64,
        blinding: u64,
        consignment: &RgbTransfer,
    ) -> Self {
        Self {
            protocol: OFFLINE_PROTOCOL.into(),
            genesis: genesis.into(),
            txid: tx.compute_txid().to_string(),
            vout,
            script: hex::encode(script.as_bytes()),
            contract: contract_id.to_string(),
            amount,
            blinding,
            format: RGB_FORMAT.into(),
            consignment: general_purpose::STANDARD.encode(consignment_to_bytes(consignment)),
            raw_tx: hex::encode(serialize(tx)),
        }
    }

    /// Frozen plaintext bytes, checked against the §7 size limit.
    pub(crate) fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let bytes = serde_json::to_vec(self).expect("serializable");
        if bytes.len() > MAX_PACKAGE_SIZE {
            return Err(invalid_proof(format!(
                "package is {} bytes, max {MAX_PACKAGE_SIZE}",
                bytes.len()
            )));
        }
        Ok(bytes)
    }

    /// Parse and check every encoding (§7). Semantic checks against the chain and the discovery
    /// happen when receiving (§10.2).
    pub(crate) fn decode(bytes: &[u8]) -> Result<DecodedPackage, Error> {
        if bytes.len() > MAX_PACKAGE_SIZE {
            return Err(invalid_proof("package too large"));
        }
        let p: Package = parse_strict_json(bytes, "package")?;
        for s in [
            &p.protocol,
            &p.genesis,
            &p.txid,
            &p.script,
            &p.contract,
            &p.format,
            &p.consignment,
            &p.raw_tx,
        ] {
            if !is_printable_ascii(s) {
                return Err(invalid_proof("non-printable characters"));
            }
        }
        if p.protocol != OFFLINE_PROTOCOL {
            return Err(invalid_proof(format!("protocol {}", p.protocol)));
        }
        if p.format != RGB_FORMAT {
            return Err(invalid_proof(format!("format {}", p.format)));
        }
        hex_exact(&p.genesis, 32, "genesis").map_err(invalid_proof)?;
        hex_exact(&p.txid, 32, "txid").map_err(invalid_proof)?;
        let script =
            ScriptBuf::from_bytes(hex_exact(&p.script, 34, "script").map_err(invalid_proof)?);
        if !script.is_p2tr() {
            return Err(invalid_proof("script is not P2TR"));
        }
        let contract_id = parse_contract_id(&p.contract)?;
        if p.amount == 0 {
            return Err(invalid_proof("amount must be positive"));
        }
        let consignment_bytes =
            base64_strict(&p.consignment, "consignment").map_err(invalid_proof)?;
        let consignment = consignment_from_bytes(&consignment_bytes)?;
        let raw_tx: BdkTransaction =
            deserialize(&hex_lower(&p.raw_tx, "raw_tx").map_err(invalid_proof)?)
                .map_err(|e| invalid_proof(format!("raw_tx: {e}")))?;
        if raw_tx.compute_txid().to_string() != p.txid {
            return Err(invalid_proof("raw_tx does not match txid"));
        }
        Ok(DecodedPackage {
            package: p,
            contract_id,
            script,
            consignment_bytes,
            consignment,
            raw_tx,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_json() {
        #[derive(Debug, Deserialize)]
        #[serde(deny_unknown_fields)]
        #[allow(dead_code)]
        struct T {
            a: u64,
        }
        assert!(parse_strict_json::<T>(br#"{"a":1}"#, "t").is_ok());
        for bad in [
            &br#"{"a":1,"a":2}"#[..],
            br#"{"a":1,"b":2}"#,
            br#"{}"#,
            br#"{"a":1.0}"#,
            br#"{"a":1e2}"#,
            br#"{"a":-1}"#,
            br#"{"a":01}"#,
            b"\xef\xbb\xbf{\"a\":1}",
            br#"{"a":18446744073709551616}"#,
        ] {
            assert!(
                parse_strict_json::<T>(bad, "t").is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn contract_id_canonical() {
        let cid = ContractId::copy_from_slice([42u8; 32]).unwrap();
        let s = cid.to_string();
        assert_eq!(s.len(), 52, "{s}");
        assert!(s.starts_with("rgb:"));
        assert_eq!(parse_contract_id(&s).unwrap(), cid);
        assert!(parse_contract_id(&s.replace('-', "")).is_err());
    }

    #[test]
    fn strict_base64() {
        assert_eq!(base64_strict("YWI=", "x").unwrap(), b"ab");
        for bad in ["YWI", "YWJ=", "YW I=", "YWI=\n"] {
            assert!(base64_strict(bad, "x").is_err(), "{bad}");
        }
    }
}
