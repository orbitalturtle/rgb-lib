//! Receiving: discovery (§10.1) and validation gates (§10.2). The assets are received as those of
//! any silent payment, and then spent as any other allocation.

use bdk_wallet::bitcoin::{Witness, consensus::serialize, secp256k1::PublicKey};

use super::envelope::{Context, MAX_ENVELOPE_LEN, PaymentKeys, open};
use super::package::{DecodedPackage, Package};
use super::profile::ValidProfile;
use super::signatures::verify_input_signatures;
use super::*;
use crate::database::entities::offline_payment;

/// Directory, inside the wallet one, where the proofs of received payments are backed up.
const RECEIVED_DIR: &str = "offline_payments_received";

/// An offline payment found on chain.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "camel_case", serde(rename_all = "camelCase"))]
pub struct OfflinePayment {
    /// Outpoint of the output paying this wallet
    pub outpoint: Outpoint,
    /// Height of the block the payment was found in
    pub height: u64,
    /// Bitcoin amount of the output, in sats
    pub amount_sat: u64,
    /// Status of the payment
    pub status: OfflinePaymentStatus,
    /// Why the proof is pending or invalid
    pub details: Option<String>,
    /// ID of the received asset
    pub asset_id: Option<String>,
    /// Received amount of the asset
    pub amount: Option<u64>,
}

fn parse_outpoint(s: &str) -> Option<Outpoint> {
    let (txid, vout) = s.split_once(':')?;
    Some(Outpoint {
        txid: txid.to_string(),
        vout: vout.parse().ok()?,
    })
}

impl From<offline_payment::Model> for OfflinePayment {
    fn from(m: offline_payment::Model) -> Self {
        Self {
            outpoint: parse_outpoint(&m.outpoint).expect("valid outpoint in DB"),
            height: m.height as u64,
            amount_sat: m.amount_sat as u64,
            status: m.status,
            details: m.details,
            asset_id: m.asset_id,
            amount: m.amount.and_then(|a| a.parse().ok()),
        }
    }
}

/// Why a payment couldn't be received.
enum Refusal {
    /// Retryable: the proof may still become available and valid.
    Pending(String),
    /// Final: the proof is invalid.
    Invalid(String),
}

impl From<Error> for Refusal {
    fn from(e: Error) -> Self {
        match e {
            Error::Network { .. } | Error::Indexer { .. } | Error::Proxy { .. } => {
                Refusal::Pending(e.to_string())
            }
            e => Refusal::Invalid(e.to_string()),
        }
    }
}

fn invalid(details: impl ToString) -> Refusal {
    Refusal::Invalid(details.to_string())
}

impl Wallet {
    /// Create an offline payment profile for the wallet, to publish so that payers can pay it
    /// while the wallet is offline. Payments are then found by
    /// [`sync_offline_payments`](Wallet::sync_offline_payments).
    ///
    /// The `proxies` (one or two proxy URLs) store the proofs until the wallet fetches them, and
    /// `recipient_sats` (at least [`MIN_RECIPIENT_SATS`]) is the bitcoin amount each payment sends
    /// along with the assets. More profiles, with other proxies or amount, can be created over
    /// time: they share the wallet keys and payments to any of them are received. Payments are
    /// searched from the chain tip at the time the first profile is created.
    ///
    /// A wallet with private keys is required.
    ///
    /// <div class="warning">This method is experimental and only works on regtest</div>
    pub fn create_offline_profile(
        &mut self,
        online: Online,
        proxies: Vec<String>,
        recipient_sats: u64,
    ) -> Result<OfflineProfile, Error> {
        info!(self.logger(), "Creating offline profile...");
        self.check_online(online)?;
        let pubkeys = self.get_silent_payment_pubkeys()?;
        let profile = OfflineProfile::new(
            pubkeys,
            self.bitcoin_network().into(),
            proxies,
            recipient_sats,
        );
        profile.validate()?;
        for url in &profile.proxies {
            check_proxy(url)?;
        }
        let txn = self.database().begin_transaction()?;
        if txn.get_offline_next_height()?.is_none() {
            let tip = self.indexer().get_latest_block_height()?;
            txn.set_offline_next_height(tip as u64 + 1)?;
        }
        txn.set_offline_profile(profile.to_json())?;
        txn.commit()?;
        Ok(profile)
    }

    /// Return the offline payments the wallet has found.
    pub fn list_offline_payments(&self) -> Result<Vec<OfflinePayment>, Error> {
        let txn = self.database().begin_transaction()?;
        Ok(txn
            .get_offline_payments()?
            .into_iter()
            .map(OfflinePayment::from)
            .collect())
    }

    /// Search the chain for payments to the wallet's offline profiles, then try to receive the
    /// ones whose proof is pending: fetch it from the proxies, validate it and receive the assets,
    /// which [`refresh`](Wallet::refresh) then settles.
    ///
    /// Return all the offline payments the wallet has found.
    ///
    /// A wallet with private keys is required.
    ///
    /// <div class="warning">This method is experimental and only works on regtest. Reorgs aren't
    /// handled.</div>
    pub fn sync_offline_payments(&mut self, online: Online) -> Result<Vec<OfflinePayment>, Error> {
        info!(self.logger(), "Syncing offline payments...");
        self.check_online(online)?;
        let profiles = self.offline_profiles()?;
        if profiles.is_empty() {
            return Ok(vec![]);
        }
        self.scan_offline_payments()?;
        let txn = self.database().begin_transaction()?;
        let pending: Vec<_> = txn
            .get_offline_payments()?
            .into_iter()
            .filter(|p| p.status == OfflinePaymentStatus::ProofPending)
            .collect();
        drop(txn);
        for payment in pending {
            let (status, details, received) =
                match self.receive_offline_payment(online, &payment, &profiles) {
                    Ok((asset_id, amount)) => (
                        OfflinePaymentStatus::Received,
                        None,
                        Some((asset_id, amount)),
                    ),
                    Err(Refusal::Pending(d)) => (OfflinePaymentStatus::ProofPending, Some(d), None),
                    Err(Refusal::Invalid(d)) => (OfflinePaymentStatus::Invalid, Some(d), None),
                };
            debug!(
                self.logger(),
                "Offline payment {}: {status:?} {details:?}", payment.outpoint
            );
            let mut model: offline_payment::ActiveModel = payment.into();
            model.status = ActiveValue::Set(status);
            model.details = ActiveValue::Set(details);
            if let Some((asset_id, amount)) = received {
                model.asset_id = ActiveValue::Set(Some(asset_id));
                model.amount = ActiveValue::Set(Some(amount.to_string()));
            }
            let txn = self.database().begin_transaction()?;
            txn.update_offline_payment(model)?;
            txn.commit()?;
        }
        self.list_offline_payments()
    }

    /// Every profile a payer may have used, current first.
    fn offline_profiles(&self) -> Result<Vec<ValidProfile>, Error> {
        let txn = self.database().begin_transaction()?;
        let mut profiles = txn
            .get_offline_profiles()?
            .iter()
            .map(|p| OfflineProfile::from_json(p)?.validate())
            .collect::<Result<Vec<_>, _>>()?;
        profiles.reverse();
        Ok(profiles)
    }

    /// Scan the blocks up to the tip (§10.1), recording the payments found. The scan position is
    /// saved after each block, and doesn't advance past one that can't be scanned.
    fn scan_offline_payments(&self) -> Result<(), Error> {
        let txn = self.database().begin_transaction()?;
        let Some(mut height) = txn.get_offline_next_height()? else {
            return Ok(());
        };
        drop(txn);
        let indexer = self.indexer();
        let tip = indexer.get_latest_block_height()? as u64;
        while height <= tip {
            let txn = self.database().begin_transaction()?;
            for tx in indexer.block_txs(height as u32)? {
                if tx.is_coinbase() || !tx.output.iter().any(|o| o.script_pubkey.is_p2tr()) {
                    continue;
                }
                let prevouts = indexer.prevouts(&tx)?;
                if let Some(payment) = self.scan_silent_payment(&tx, &prevouts)? {
                    info!(self.logger(), "Found offline payment {}", payment.outpoint);
                    txn.set_offline_payment(offline_payment::ActiveModel {
                        outpoint: ActiveValue::Set(payment.outpoint.to_string()),
                        height: ActiveValue::Set(height as i64),
                        amount_sat: ActiveValue::Set(payment.amount_sat as i64),
                        shared_secret: ActiveValue::Set(payment.shared_secret.serialize().to_vec()),
                        status: ActiveValue::Set(OfflinePaymentStatus::ProofPending),
                        details: ActiveValue::Set(Some(s!("not fetched yet"))),
                        ..Default::default()
                    })?;
                }
            }
            height += 1;
            txn.set_offline_next_height(height)?;
            txn.commit()?;
        }
        Ok(())
    }

    /// Fetch and decrypt the package from the proxies of every profile, in order. A missing
    /// object or a failing proxy leaves the proof pending, and a bad copy doesn't stop trying the
    /// next proxy.
    fn fetch_offline_proof(
        &self,
        profiles: &[ValidProfile],
        keys: &PaymentKeys,
        ctx: &Context,
    ) -> Result<(Vec<u8>, DecodedPackage), Refusal> {
        let mut urls: Vec<&String> = vec![];
        for url in profiles.iter().flat_map(|p| &p.profile.proxies) {
            if !urls.contains(&url) {
                urls.push(url);
            }
        }
        let mut errors = vec![];
        for url in urls {
            let attempt = || -> Result<Option<(Vec<u8>, DecodedPackage)>, Error> {
                let res = ProxyClient::new(url)?.get_consignment(&keys.transfer_id)?;
                let got = match (res.result, res.error) {
                    (Some(got), _) => got,
                    (None, Some(err)) => match map_proxy_error(err) {
                        Error::NoConsignment => return Ok(None),
                        e => return Err(e),
                    },
                    (None, None) => {
                        return Err(Error::Proxy {
                            details: s!("response has neither result nor error"),
                        });
                    }
                };
                // the proxy metadata must match what was derived independently
                if got.sender_pk != keys.sender_pk_hex() || got.batch {
                    return Err(invalid_proof("proxy metadata mismatch"));
                }
                let envelope = general_purpose::STANDARD
                    .decode(&got.consignment)
                    .map_err(invalid_proof)?;
                if envelope.len() > MAX_ENVELOPE_LEN {
                    return Err(invalid_proof("envelope too large"));
                }
                let plaintext = open(&envelope, &keys.payload_key, ctx)?;
                if hex::encode(sha256_digest(&plaintext)) != got.consignment_hash {
                    return Err(invalid_proof("consignment_hash mismatch"));
                }
                let decoded = Package::decode(&plaintext)?;
                Ok(Some((plaintext, decoded)))
            };
            match attempt() {
                Ok(Some(found)) => return Ok(found),
                Ok(None) => errors.push(format!("{url}: not found")),
                Err(e) => errors.push(format!("{url}: {e}")),
            }
        }
        Err(Refusal::Pending(errors.join("; ")))
    }

    /// Fetch, validate and receive one payment (§10.2), returning the asset ID and amount.
    fn receive_offline_payment(
        &mut self,
        online: Online,
        payment: &offline_payment::Model,
        profiles: &[ValidProfile],
    ) -> Result<(String, u64), Refusal> {
        let outpoint = parse_outpoint(&payment.outpoint).ok_or_else(|| invalid("bad outpoint"))?;
        let txid = Txid::from_str(&outpoint.txid).map_err(invalid)?;
        let shared_secret = PublicKey::from_slice(&payment.shared_secret).map_err(invalid)?;
        let current = &profiles[0];
        let ctx = Context::new(
            &current.profile.genesis,
            &outpoint.txid,
            outpoint.vout,
            &current.pubkeys.scan,
            &current.pubkeys.spend,
        )?;
        let keys = PaymentKeys::derive(&shared_secret, &ctx);

        // 1. confirmed in the active chain; authenticated prevouts; destination recomputed
        let indexer = self.indexer();
        if indexer
            .get_tx_confirmations(&outpoint.txid)?
            .is_none_or(|c| c == 0)
        {
            return Err(Refusal::Pending(s!("not confirmed")));
        }
        let chain_tx = indexer.get_tx(&txid)?;
        let prevouts = indexer.prevouts(&chain_tx)?;
        let chain_payment = self.scan_silent_payment(&chain_tx, &prevouts)?;
        if chain_payment
            .as_ref()
            .is_none_or(|p| p.outpoint != outpoint || p.shared_secret != shared_secret)
        {
            return Err(invalid(
                "destination no longer derives from the chain transaction",
            ));
        }

        // 2. proxy object, envelope and AEAD
        let (plaintext, dp) = self.fetch_offline_proof(profiles, &keys, &ctx)?;
        let p = &dp.package;

        // 3. package claims match the discovery and the profile policy
        if p.genesis != current.profile.genesis
            || p.txid != outpoint.txid
            || p.vout != outpoint.vout
            || dp.script != chain_tx.output[outpoint.vout as usize].script_pubkey
        {
            return Err(invalid("package does not match the payment"));
        }
        if !profiles
            .iter()
            .any(|p| p.profile.recipient_sats == payment.amount_sat as u64)
        {
            return Err(invalid("output value differs from recipient_sats"));
        }

        // 4. raw_tx: same non-witness tx, valid signatures, same BIP352 input keys
        let mut a = dp.raw_tx.clone();
        let mut b = chain_tx.clone();
        a.input.iter_mut().for_each(|i| i.witness = Witness::new());
        b.input.iter_mut().for_each(|i| i.witness = Witness::new());
        if serialize(&a) != serialize(&b) {
            return Err(invalid("raw_tx differs from the chain transaction"));
        }
        verify_input_signatures(&dp.raw_tx, &prevouts)?;
        if self.scan_silent_payment(&dp.raw_tx, &prevouts)? != chain_payment {
            return Err(invalid("raw_tx witnesses yield other BIP352 input keys"));
        }
        // the RGB terminal witness must disclose the originally published signed transaction
        let terminal = dp
            .consignment
            .bundles
            .iter()
            .find(|b| b.witness_id() == txid)
            .ok_or_else(|| invalid("no terminal bundle for the payment txid"))?;
        if terminal.tx != dp.raw_tx {
            return Err(invalid(
                "terminal witness is not the published signed transaction",
            ));
        }

        // 5. contract and schema
        if dp.consignment.contract_id().to_string() != p.contract {
            return Err(invalid("consignment contract differs from package"));
        }
        let schema = AssetSchema::try_from(dp.consignment.schema_id())?;
        if schema != AssetSchema::Nia {
            return Err(invalid(format!("unsupported schema {schema}")));
        }

        // back up the complete proof before anything else (§10.2)
        let dir = self
            .wallet_dir()
            .join(RECEIVED_DIR)
            .join(payment.outpoint.replace(':', "_"));
        fs::create_dir_all(&dir).map_err(Error::from)?;
        fs::write(dir.join("package.json"), &plaintext).map_err(Error::from)?;
        let consignment_path = dir.join("consignment.rgb");
        fs::write(&consignment_path, &dp.consignment_bytes).map_err(Error::from)?;

        // 8 (first half). the seal must still be unspent before accepting it for a new spend
        let bdk_outpoint = BdkOutPoint::new(txid, outpoint.vout);
        if indexer.output_spent_on_chain(&bdk_outpoint)? {
            return Err(invalid("seal already spent"));
        }

        // 6-7. full RGB validation, which must yield exactly the package amount, saving the
        // transfer only if valid
        let asset_id = dp.contract_id.to_string();
        self.receive_silent_payment(
            online,
            &chain_tx,
            &prevouts,
            consignment_path.to_string_lossy().to_string(),
            asset_id.clone(),
            p.amount,
            1,
        )?;
        Ok((asset_id, p.amount))
    }
}
