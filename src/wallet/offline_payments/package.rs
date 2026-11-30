//! Plaintext package (§7), carrying the proof of a payment.

use bdk_wallet::bitcoin::consensus::serialize;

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

/// Serialize a transfer as the binary container (prefix + magic + strict body).
fn consignment_to_bytes(c: &RgbTransfer) -> Vec<u8> {
    let mut out = vec![];
    c.save(&mut out).expect("writing to a vec");
    out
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
}
