//! Offline payments on regtest: Bob pays Alice's profile while she is offline, then Alice finds
//! the payment on chain and receives the assets.
//!
//! Needs the test services (`tests/regtest.sh start`); run with:
//!
//! ```sh
//! cargo run --example offline_payments --features bip353 [-- <name> [<DNS resolver>]]
//! ```
//!
//! Alice restores the same seed on every run, so her profile doesn't change. Without a name, Bob
//! gets it as a URI. With a BIP353 name (e.g. `alice@example.com`), Bob resolves it through DNS,
//! validating DNSSEC (the resolver defaults to 8.8.8.8:53): publish the record the example prints
//! in a DNSSEC-signed zone first. The profile only points to local services, so a name published
//! once serves anyone running the example on their own regtest.

use std::{collections::HashMap, process::Command, thread::sleep, time::Duration};

use rgb_lib::{
    AssetSchema, BitcoinNetwork, Error,
    keys::{Keys, WitnessVersion, generate_keys, restore_keys},
    wallet::{
        BitcoindAuth, DatabaseType, IndexerConfig, OfflinePaymentStatus, Online, OnlineOptions,
        RgbWalletOpsOffline, RgbWalletOpsOnline, SinglesigKeys, Wallet, WalletData,
        offline_payments::OfflineProfile,
    },
};

const BITCOIND_URL: &str = "http://127.0.0.1:18443";
const PROXY_URL: &str = "http://127.0.0.1:3000/json-rpc";
const FEE_RATE: u64 = 2;
const MIN_CONFIRMATIONS: u8 = 1;
const RECIPIENT_SATS: u64 = 20_000;
/// Alice's seed, public: regtest only.
const ALICE_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

/// A `bitcoin-cli` call on the regtest node of the test services.
fn bitcoin_cli(args: &[&str]) {
    let status = Command::new("docker")
        .args([
            "compose",
            "-f",
            "tests/compose.yaml",
            "exec",
            "-T",
            "-u",
            "blits",
        ])
        .args(["bitcoind", "bitcoin-cli", "-regtest", "-rpcwallet=miner"])
        .args(args)
        .stdout(std::process::Stdio::null())
        .status()
        .expect("docker is needed");
    assert!(status.success(), "bitcoin-cli {args:?} failed");
}

fn mine() {
    bitcoin_cli(&["-generate", "1"]);
}

struct Party {
    wallet: Wallet,
    online: Online,
}

impl Party {
    fn new(data_dir: &str, keys: Keys) -> Result<Self, Error> {
        let mut wallet = Wallet::new(
            WalletData {
                data_dir: data_dir.to_string(),
                bitcoin_network: BitcoinNetwork::Regtest,
                database_type: DatabaseType::Sqlite,
                max_allocations_per_utxo: 5,
                supported_schemas: vec![AssetSchema::Nia],
                allow_reckless_schemas: false,
            },
            SinglesigKeys::from_keys(&keys, None),
        )?;
        let online = wallet.go_online(OnlineOptions {
            indexer_config: IndexerConfig::Bitcoind {
                url: BITCOIND_URL.to_string(),
                auth: BitcoindAuth::UserPass {
                    username: "user".to_string(),
                    password: "default_password".to_string(),
                },
            },
            skip_consistency_check: false,
            vanilla_sync_lookback: 20,
            failed_witness_receive_grace_secs: 3600,
            proxy_auth_keys: HashMap::new(),
            evm_chains: HashMap::new(),
        })?;
        Ok(Self { wallet, online })
    }

    /// Fund the wallet and create UTXOs large enough to pay a profile's sats.
    fn fund(&mut self) -> Result<(), Error> {
        bitcoin_cli(&["sendtoaddress", &self.wallet.get_address()?, "0.01"]);
        mine();
        self.wallet
            .create_utxos(self.online, false, Some(3), Some(100_000), FEE_RATE, false)?;
        mine();
        Ok(())
    }

    fn balance(&self, asset_id: &str) -> Result<u64, Error> {
        Ok(self
            .wallet
            .get_asset_balance(asset_id.to_string())?
            .spendable)
    }
}

fn main() -> Result<(), Error> {
    let data = std::env::temp_dir().join("rgb-lib-offline-payments");
    let _ = std::fs::remove_dir_all(&data);
    let dir = |who: &str| {
        let d = data.join(who);
        std::fs::create_dir_all(&d).unwrap();
        d.to_string_lossy().to_string()
    };

    println!("== Alice creates her profile and shares it, then goes offline");
    let mut args = std::env::args().skip(1);
    let name = args.next();
    let dns_resolver = args.next().unwrap_or_else(|| "8.8.8.8:53".to_string());

    let alice_keys = restore_keys(
        BitcoinNetwork::Regtest,
        ALICE_MNEMONIC.to_string(),
        WitnessVersion::Taproot,
    )?;
    let mut alice = Party::new(&dir("alice"), alice_keys)?;
    let profile = alice.wallet.create_offline_profile(
        alice.online,
        vec![PROXY_URL.to_string()],
        RECIPIENT_SATS,
    )?;
    let uri = profile.to_uri()?;
    println!("profile URI: {uri}");
    let shown_name = name.as_deref().unwrap_or("alice@example.com");
    println!(
        "to be paid at {shown_name}, publish in a DNSSEC-signed zone:\n{}",
        profile.txt_record(shown_name, 3600)?
    );

    println!("\n== Bob issues an asset and pays Alice's profile");
    let bob_keys = generate_keys(BitcoinNetwork::Regtest, WitnessVersion::Taproot);
    let mut bob = Party::new(&dir("bob"), bob_keys)?;
    bob.fund()?;
    let asset =
        bob.wallet
            .issue_asset_nia("TKN".to_string(), "Token".to_string(), 0, vec![1000])?;
    let profile = match name {
        None => OfflineProfile::from_uri(&uri)?,
        Some(name) => {
            println!("resolving {name} through {dns_resolver}");
            let resolved =
                rgb_lib::wallet::offline_payments::resolve_offline_name(&name, &dns_resolver)?;
            println!(
                "{name} -> {} (DNSSEC proof: {} bytes)",
                resolved.uri,
                resolved.dnssec_proof.len()
            );
            if resolved.profile != profile {
                eprintln!("{name} doesn't hold Alice's profile: publish the record above");
                std::process::exit(1);
            }
            resolved.profile
        }
    };
    let sent = bob.wallet.pay_offline_profile(
        bob.online,
        profile,
        asset.asset_id.clone(),
        100,
        FEE_RATE,
        MIN_CONFIRMATIONS,
    )?;
    println!("paid in {}:{}", sent.txid, sent.vout);
    mine();
    bob.wallet.refresh(bob.online, None, vec![], false)?;
    println!("Bob's balance: {}", bob.balance(&asset.asset_id)?);

    println!("\n== Alice comes back online and finds the payment");
    for _ in 0..20 {
        let payments = alice.wallet.sync_offline_payments(alice.online)?;
        for p in &payments {
            println!(
                "{}:{} {:?} {}",
                p.outpoint.txid,
                p.outpoint.vout,
                p.status,
                p.details.as_deref().unwrap_or("")
            );
        }
        if payments
            .iter()
            .any(|p| p.status == OfflinePaymentStatus::Received)
        {
            alice.wallet.refresh(alice.online, None, vec![], false)?;
            println!("Alice's balance: {}", alice.balance(&asset.asset_id)?);
            return Ok(());
        }
        sleep(Duration::from_secs(1));
    }
    panic!("the payment wasn't received");
}
