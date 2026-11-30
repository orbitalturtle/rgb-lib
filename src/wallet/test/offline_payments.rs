use super::*;

use crate::wallet::offline_payments::OfflineProfile;

/// The profile of a wallet, with a proxy.
fn profile_of(party: &SinglesigParty) -> OfflineProfile {
    OfflineProfile::new(
        party.wallet.get_silent_payment_pubkeys().unwrap(),
        BdkNetwork::Regtest,
        vec![PROXY_URL.to_string()],
        20_000,
    )
}

/// A payment to a profile is broadcast after storing the proof on its proxy.
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn pay_success() {
    initialize();

    let mut payer = get_funded_party!();
    let rcv = get_empty_party!();
    let asset_id = payer.issue_asset_nia(None).asset_id;
    let profile = profile_of(&rcv);
    let sent = payer
        .wallet
        .pay_offline_profile(
            payer.online,
            profile.clone(),
            asset_id.clone(),
            100,
            FEE_RATE,
            MIN_CONFIRMATIONS,
        )
        .unwrap();
    mine(false);
    payer.wait_for_refresh(None);
    assert_eq!(payer.get_asset_balance(&asset_id).settled, AMOUNT - 100);
    assert!(get_tx_height(&sent.txid).is_some_and(|c| c > 0));
}

/// Payments fail before reserving anything when the profile or amount can't be paid.
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn pay_fail() {
    initialize();

    let mut payer = get_funded_party!();
    let rcv = get_empty_party!();
    let asset_id = payer.issue_asset_nia(None).asset_id;
    let profile = profile_of(&rcv);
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
}
