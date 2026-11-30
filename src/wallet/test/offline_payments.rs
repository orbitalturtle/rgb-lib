use super::*;

use crate::wallet::offline_payments::{OfflinePayment, OfflineProfile};

/// Profiles take more sats than the default UTXOs hold.
fn create_large_utxos(party: &mut SinglesigParty) {
    party.create_utxos(false, Some(2), Some(100_000), FEE_RATE, None);
}

fn create_profile(party: &mut SinglesigParty) -> OfflineProfile {
    let profile = party
        .wallet
        .create_offline_profile(party.online, vec![PROXY_URL.to_string()], 20_000)
        .unwrap();
    // profiles travel as URIs (e.g. in a BIP353 record)
    OfflineProfile::from_uri(&profile.to_uri().unwrap()).unwrap()
}

/// Sync the offline payments until the one at `outpoint` reaches `status`.
fn wait_for_payment(
    party: &mut SinglesigParty,
    outpoint: &Outpoint,
    status: OfflinePaymentStatus,
) -> OfflinePayment {
    let mut found = None;
    let mut last = vec![];
    let done = wait_for_function(
        || {
            last = party.wallet.sync_offline_payments(party.online).unwrap();
            found = last
                .iter()
                .find(|p| &p.outpoint == outpoint && p.status == status)
                .cloned();
            found.is_some()
        },
        30,
        500,
    );
    assert!(done, "payments: {last:?}");
    found.unwrap()
}

/// A payment to a profile is found and received by its wallet, which can spend the assets to
/// another profile.
#[cfg(all(feature = "bitcoind", feature = "electrum"))]
#[test]
#[parallel]
fn success() {
    initialize();

    let mut payer = get_funded_party!();
    // scanning blocks needs Bitcoin Core (or Esplora, on another chain in the tests)
    let mut rcv_1 = get_funded_party!(BITCOIND_URL.to_string());
    let mut rcv_2 = get_empty_party!(BITCOIND_URL.to_string());
    create_large_utxos(&mut payer);
    create_large_utxos(&mut rcv_1);
    let asset_id = payer.issue_asset_nia(None).asset_id;
    let profile_1 = create_profile(&mut rcv_1);
    let profile_2 = create_profile(&mut rcv_2);

    // pay, with the recipient offline
    let sent = payer
        .wallet
        .pay_offline_profile(
            payer.online,
            profile_1.clone(),
            asset_id.clone(),
            100,
            FEE_RATE,
            MIN_CONFIRMATIONS,
        )
        .unwrap();
    let outpoint = Outpoint {
        txid: sent.txid.clone(),
        vout: sent.vout,
    };
    // the unconfirmed payment isn't found yet
    assert!(
        rcv_1
            .wallet
            .sync_offline_payments(rcv_1.online)
            .unwrap()
            .is_empty()
    );
    mine(false);
    payer.wait_for_refresh(None);
    assert_eq!(payer.get_asset_balance(&asset_id).settled, AMOUNT - 100);

    // the recipient finds and receives it
    let payment = wait_for_payment(&mut rcv_1, &outpoint, OfflinePaymentStatus::Received);
    assert_eq!(payment.amount_sat, profile_1.recipient_sats);
    assert_eq!(payment.asset_id.as_deref(), Some(asset_id.as_str()));
    assert_eq!(payment.amount, Some(100));
    assert_eq!(payment.details, None);
    rcv_1.wait_for_refresh(None);
    assert_eq!(rcv_1.get_asset_balance(&asset_id).spendable, 100);
    // syncing again changes nothing
    assert_eq!(
        rcv_1.wallet.sync_offline_payments(rcv_1.online).unwrap(),
        vec![payment]
    );

    // the received assets pay another profile
    let sent = rcv_1
        .wallet
        .pay_offline_profile(
            rcv_1.online,
            profile_2,
            asset_id.clone(),
            60,
            FEE_RATE,
            MIN_CONFIRMATIONS,
        )
        .unwrap();
    mine(false);
    let outpoint = Outpoint {
        txid: sent.txid,
        vout: sent.vout,
    };
    wait_for_payment(&mut rcv_2, &outpoint, OfflinePaymentStatus::Received);
    rcv_1.wait_for_refresh(None);
    rcv_2.wait_for_refresh(None);
    assert_eq!(rcv_1.get_asset_balance(&asset_id).spendable, 40);
    assert_eq!(rcv_2.get_asset_balance(&asset_id).spendable, 60);
    assert_eq!(rcv_1.wallet.list_offline_payments().unwrap().len(), 1);
}

/// Payments fail before reserving anything when the profile or amount can't be paid.
#[cfg(all(feature = "bitcoind", feature = "electrum"))]
#[test]
#[parallel]
fn fail() {
    initialize();

    let mut payer = get_funded_party!();
    let mut rcv = get_empty_party!(BITCOIND_URL.to_string());
    let asset_id = payer.issue_asset_nia(None).asset_id;
    let profile = create_profile(&mut rcv);
    let pay = |payer: &mut SinglesigParty, profile: OfflineProfile, amount: u64| {
        payer.wallet.pay_offline_profile(
            payer.online,
            profile,
            asset_id.clone(),
            amount,
            FEE_RATE,
            MIN_CONFIRMATIONS,
        )
    };

    let res = pay(&mut payer, profile.clone(), 0);
    assert_matches!(res, Err(Error::InvalidAmountZero));
    let unreachable = OfflineProfile {
        proxies: vec![s!("http://127.0.0.1:1/json-rpc")],
        ..profile.clone()
    };
    let res = pay(&mut payer, unreachable, 10);
    assert_matches!(res, Err(Error::Proxy { .. }));
    let tampered = OfflineProfile {
        recipient_sats: 1,
        ..profile
    };
    let res = pay(&mut payer, tampered, 10);
    assert_matches!(res, Err(Error::InvalidOfflineProfile { .. }));
    // nothing was reserved
    assert_eq!(payer.get_asset_balance(&asset_id).spendable, AMOUNT);
    // a profile can't be created with invalid parameters
    let res = rcv
        .wallet
        .create_offline_profile(rcv.online, vec![PROXY_URL.to_string()], 1);
    assert_matches!(res, Err(Error::InvalidOfflineProfile { .. }));
}

/// Payers may use a replaced profile (e.g. from a cached record): payments to any profile the
/// wallet created are received, while one with sats no profile asks for is refused.
#[cfg(all(feature = "bitcoind", feature = "electrum"))]
#[test]
#[parallel]
fn replaced_profiles() {
    initialize();

    let mut payer = get_funded_party!();
    let mut rcv = get_empty_party!(BITCOIND_URL.to_string());
    payer.create_utxos(false, Some(4), Some(100_000), FEE_RATE, None);
    let asset_id = payer.issue_asset_nia(None).asset_id;
    let old = create_profile(&mut rcv);
    let new = rcv
        .wallet
        .create_offline_profile(rcv.online, vec![PROXY_URL.to_string()], 30_000)
        .unwrap();
    let unknown = OfflineProfile {
        recipient_sats: 25_000,
        ..new.clone()
    };
    let mut pay = |profile: OfflineProfile, amount: u64| {
        let sent = payer
            .wallet
            .pay_offline_profile(
                payer.online,
                profile,
                asset_id.clone(),
                amount,
                FEE_RATE,
                MIN_CONFIRMATIONS,
            )
            .unwrap();
        mine(false);
        payer.wait_for_refresh(None);
        Outpoint {
            txid: sent.txid,
            vout: sent.vout,
        }
    };
    let to_old = pay(old, 50);
    let to_new = pay(new, 7);
    let to_unknown = pay(unknown, 3);

    let old_payment = wait_for_payment(&mut rcv, &to_old, OfflinePaymentStatus::Received);
    assert_eq!(old_payment.amount_sat, 20_000);
    let new_payment = wait_for_payment(&mut rcv, &to_new, OfflinePaymentStatus::Received);
    assert_eq!(new_payment.amount_sat, 30_000);
    let refused = wait_for_payment(&mut rcv, &to_unknown, OfflinePaymentStatus::Invalid);
    assert!(
        refused
            .details
            .as_ref()
            .is_some_and(|d| d.contains("recipient_sats")),
        "{refused:?}"
    );
    rcv.wait_for_refresh(None);
    assert_eq!(rcv.get_asset_balance(&asset_id).spendable, 57);
}

/// A payment whose proof is gone from every proxy stays pending, and nothing is received.
#[cfg(all(feature = "bitcoind", feature = "electrum"))]
#[test]
#[parallel]
fn missing_proof() {
    use crate::wallet::offline_payments::envelope::{Context, PaymentKeys};

    initialize();

    let mut payer = get_funded_party!();
    let mut rcv = get_empty_party!(BITCOIND_URL.to_string());
    create_large_utxos(&mut payer);
    let asset_id = payer.issue_asset_nia(None).asset_id;
    let profile = create_profile(&mut rcv);
    let sent = payer
        .wallet
        .pay_offline_profile(
            payer.online,
            profile.clone(),
            asset_id,
            10,
            FEE_RATE,
            MIN_CONFIRMATIONS,
        )
        .unwrap();
    mine(false);

    // the recipient's copy is deleted before it syncs
    let indexer = rcv.wallet.indexer();
    let tx = indexer
        .get_tx(&Txid::from_str(&sent.txid).unwrap())
        .unwrap();
    let prevouts = indexer.prevouts(&tx).unwrap();
    let payment = rcv
        .wallet
        .scan_silent_payment(&tx, &prevouts)
        .unwrap()
        .unwrap();
    let pubkeys = rcv.wallet.get_silent_payment_pubkeys().unwrap();
    let ctx = Context::new(
        &profile.genesis,
        &sent.txid,
        sent.vout,
        &pubkeys.scan,
        &pubkeys.spend,
    )
    .unwrap();
    let keys = PaymentKeys::derive(&payment.shared_secret, &ctx);
    let message = delete_transfer_message(&keys.transfer_id);
    let signature = hex::encode(sign_ed25519(
        &keys.invoice_key,
        &sha256_digest(message.as_bytes()),
    ));
    let deleted = ProxyClient::new(PROXY_URL)
        .unwrap()
        .delete_transfer(&keys.transfer_id, &signature)
        .unwrap();
    assert_eq!(deleted.result, Some(true), "{:?}", deleted.error);

    let outpoint = Outpoint {
        txid: sent.txid,
        vout: sent.vout,
    };
    let pending = wait_for_payment(&mut rcv, &outpoint, OfflinePaymentStatus::ProofPending);
    assert!(pending.details.is_some(), "{pending:?}");
    // syncing again keeps it pending
    let payments = rcv.wallet.sync_offline_payments(rcv.online).unwrap();
    assert_eq!(payments[0].status, OfflinePaymentStatus::ProofPending);
    assert!(
        rcv.wallet
            .list_assets(vec![])
            .unwrap()
            .nia
            .unwrap()
            .is_empty()
    );
}
