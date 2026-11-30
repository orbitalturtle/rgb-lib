//! Paying a profile: construction (§6.1), proof export and publication gate (§6.2), broadcast.

use super::envelope::{Context, PaymentKeys, seal};
use super::package::Package;
use super::*;
use crate::wallet::silent_payments::SilentPaymentRecipient;

/// Margin kept below a proxy's maximum expiration, for clock skew.
const EXPIRY_MARGIN_SECS: u64 = 600;
/// Validity of the send operation, which completes within the call.
const SEND_EXPIRATION_SECS: u64 = 3600;
/// Directory, inside the wallet one, where the artifacts of sent payments are kept.
const SENT_DIR: &str = "offline_payments_sent";

/// An offline payment that has been sent.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "camel_case", serde(rename_all = "camelCase"))]
pub struct OfflinePaymentSent {
    /// ID of the payment transaction
    pub txid: String,
    /// Vout of the output paying the recipient
    pub vout: u32,
}

fn proxy_error(url: &str, details: impl fmt::Display) -> Error {
    Error::Proxy {
        details: format!("{url}: {details}"),
    }
}

/// `rpc(s)://` transport endpoint form of an `http(s)://` proxy URL.
fn transport_endpoint(url: &str) -> String {
    if let Some(rest) = url.strip_prefix("https://") {
        format!("rpcs://{rest}")
    } else if let Some(rest) = url.strip_prefix("http://") {
        format!("rpc://{rest}")
    } else {
        url.to_string()
    }
}

/// The expiration of a proof's invoice on a proxy, checking it supports the protocol: as late as
/// the proxy allows, minus a skew margin, so that the recipient has the longest time to fetch it.
fn proxy_expiration(url: &str) -> Result<u64, Error> {
    let info = check_proxy(url)?;
    let num = |v: &Option<String>, f: &str| {
        v.as_ref()
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or_else(|| proxy_error(url, format!("server.info: missing {f}")))
    };
    let current_time = num(&info.current_time, "current_time")?;
    let max_expiry = num(&info.max_expiry_secs, "max_expiry_secs")?;
    Ok(current_time + Ord::max(max_expiry.saturating_sub(EXPIRY_MARGIN_SECS), 1))
}

impl Wallet {
    /// Pay `amount` of the asset with ID `asset_id` to an offline payment `profile`, which must
    /// have been obtained through an authenticated channel.
    ///
    /// The payment is a silent payment, whose encrypted proof is stored on every proxy of the
    /// profile, and read back, before the transaction is broadcast: the recipient can be offline
    /// until it finds the payment on chain. The output pays the profile's `recipient_sats`
    /// (at least [`MIN_RECIPIENT_SATS`](super::MIN_RECIPIENT_SATS)), which, as the fees, come from
    /// the wallet's colorable UTXOs: create them large enough (see
    /// [`create_utxos`](Wallet::create_utxos)).
    pub fn pay_offline_profile(
        &mut self,
        online: Online,
        profile: OfflineProfile,
        asset_id: String,
        amount: u64,
        fee_rate: u64,
        min_confirmations: u8,
    ) -> Result<OfflinePaymentSent, Error> {
        info!(self.logger(), "Paying offline profile...");
        let vp = profile.validate()?;
        if vp.network != BdkNetwork::from(self.bitcoin_network()) {
            return Err(Error::InvalidOfflineProfile {
                details: s!("profile is for another chain"),
            });
        }
        if amount == 0 {
            return Err(Error::InvalidAmountZero);
        }
        let contract_id = ContractId::from_str(&asset_id).map_err(|_| Error::AssetNotFound {
            asset_id: asset_id.clone(),
        })?;
        // fail early on unusable proxies, before reserving any input
        let mut expirations = vec![];
        for url in &profile.proxies {
            expirations.push(proxy_expiration(url)?);
        }

        let blinding: u64 = rand::random();
        let sats = profile.recipient_sats;
        let begin = self.send_begin_silent_payment(
            online,
            asset_id.clone(),
            SilentPaymentRecipient {
                pubkeys: vp.pubkeys,
                amount,
                amount_sat: sats,
                blinding: Some(blinding),
            },
            fee_rate,
            min_confirmations,
            now().unix_timestamp() as u64 + SEND_EXPIRATION_SECS,
        )?;
        let vout = begin.vout;
        let psbt = Psbt::from_str(&begin.send_begin.psbt)?;
        // verify the destination and value before signing (§6.1)
        let script = match psbt.unsigned_tx.output.get(vout as usize) {
            Some(out) if out.script_pubkey.is_p2tr() && out.value.to_sat() == sats => {
                out.script_pubkey.clone()
            }
            _ => {
                return Err(Error::Internal {
                    details: s!("unexpected offline payment output"),
                });
            }
        };

        let signed = self.sign_psbt(psbt.to_string(), None)?;
        let signed_psbt = Psbt::from_str(&signed)?;
        if signed_psbt.unsigned_tx != psbt.unsigned_tx {
            return Err(Error::Internal {
                details: s!("signing changed the transaction"),
            });
        }
        let tx = signed_psbt
            .clone()
            .extract_tx()
            .map_err(InternalError::from)?;
        let txid = tx.compute_txid().to_string();

        // being a donation, the consignment embeds the signed TX in its terminal bundle (§6.2)
        self.create_consignments(signed.clone())?;
        let consignment_path = self.get_send_consignment_path(&asset_id, &txid);
        let consignment =
            RgbTransfer::load_file(&consignment_path).map_err(|_| Error::InvalidFilePath {
                file_path: consignment_path.to_string_lossy().to_string(),
            })?;
        if !consignment.bundles.iter().any(|b| b.tx == tx) {
            return Err(Error::Internal {
                details: s!("consignment does not carry the signed transaction"),
            });
        }

        // package, context, keys, single encryption
        let package = Package::new(
            &profile.genesis,
            &tx,
            vout,
            &script,
            &contract_id,
            amount,
            blinding,
            &consignment,
        );
        let plaintext = package.to_bytes()?;
        let ctx = Context::new(
            &profile.genesis,
            &txid,
            vout,
            &vp.pubkeys.scan,
            &vp.pubkeys.spend,
        )?;
        let keys = PaymentKeys::derive(&begin.shared_secret, &ctx);
        let envelope = seal(&plaintext, &keys.payload_key, &ctx)?;
        let consignment_hash = hex::encode(sha256_digest(&plaintext));

        // persist the proof before publishing it
        let dir = self.wallet_dir().join(SENT_DIR).join(&txid);
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("package.json"), &plaintext)?;
        let envelope_path = dir.join("envelope.bin");
        fs::write(&envelope_path, &envelope)?;

        // publication gate: every proxy of the profile must pass read-back before broadcast
        for (url, expires_at) in profile.proxies.iter().zip(expirations) {
            self.publish_proof(
                url,
                &keys,
                &envelope_path,
                &envelope,
                &consignment_hash,
                expires_at,
            )?;
        }

        let res = self.send_end(online, signed)?;
        if res.txid != txid {
            return Err(Error::Internal {
                details: s!("send_end broadcast another transaction"),
            });
        }
        info!(self.logger(), "Paid offline profile in {txid}:{vout}");
        Ok(OfflinePaymentSent { txid, vout })
    }

    /// Reserve, upload and read back the proof on one proxy (§6.2 gate, §9).
    fn publish_proof(
        &self,
        url: &str,
        keys: &PaymentKeys,
        envelope_path: &Path,
        envelope: &[u8],
        consignment_hash: &str,
        expires_at: u64,
    ) -> Result<(), Error> {
        let client = ProxyClient::new(url)?;
        let prepared = client.prepare_invoice(
            &keys.invoice_id,
            &expires_at.to_string(),
            &keys.invoice_pk_hex(),
            1,
            None,
        )?;
        if let Some(err) = prepared.error {
            return Err(proxy_error(url, map_proxy_error(err)));
        }
        let data = PostConsignmentData {
            invoice_id: keys.invoice_id.clone(),
            transfer_id: keys.transfer_id.clone(),
            sender_transport_endpoint: transport_endpoint(url),
            sender_pk: keys.sender_pk_hex(),
            consignment_hash: consignment_hash.to_string(),
            batch: false,
            signature: hex::encode(sign_ed25519(
                &keys.sender_key,
                &sha256_digest(
                    post_consignment_message(
                        &keys.transfer_id,
                        consignment_hash,
                        &hex::encode(sha256_digest(envelope)),
                    )
                    .as_bytes(),
                ),
            )),
        };
        // an identical re-post (e.g. a retry after our own upload) is accepted by the proxy
        self.post_consignment_with_pow(&client, &data, envelope_path)?
            .map_err(|e| proxy_error(url, e))?;
        // read-back gate: compare every byte and field, never trust the post result alone
        let got = client
            .get_consignment(&keys.transfer_id)?
            .result
            .ok_or_else(|| proxy_error(url, "read-back: proof missing"))?;
        let same = general_purpose::STANDARD
            .decode(&got.consignment)
            .is_ok_and(|e| e == envelope);
        if !same
            || got.sender_pk != keys.sender_pk_hex()
            || got.consignment_hash != consignment_hash
            || got.batch
        {
            return Err(proxy_error(
                url,
                "read-back does not match the uploaded proof",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_endpoints() {
        assert_eq!(
            transport_endpoint("http://127.0.0.1:3000/json-rpc"),
            "rpc://127.0.0.1:3000/json-rpc"
        );
        assert_eq!(
            transport_endpoint("https://p.example/json-rpc"),
            "rpcs://p.example/json-rpc"
        );
    }
}
