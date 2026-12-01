# Offline payments

> Experimental, regtest only.

Offline payments let a wallet be paid RGB assets while it is offline. They implement
[Offline RGB Payments with Silent Payments and RGB Proxy Storage](https://gist.github.com/borismaxi/fc6938c813ebafd80aa21bf972fdccaf),
with some divergences from that draft.

1. The recipient creates a reusable **profile**: its silent payment keys, one or two RGB proxies and
   the amount of bitcoins (`recipient_sats`) each payment output must hold. It shares the profile
   (as a URI, or under a BIP353 name) and can go offline.
2. A payer pays the profile with a silent payment: a fresh Taproot output only the recipient can
   find and spend. Before broadcasting, it stores the encrypted proof of the payment (the
   consignment) on every proxy of the profile and reads it back.
3. Later, the recipient scans the chain, finds the output, derives where the proof is stored and
   how to decrypt it, fetches it, validates it and receives the assets. They can be spent as any
   others.

The payer and the recipient never need to be online at the same time. What the proxies store is
encrypted, under an ID derived from a secret only the payer and the recipient share.

## Example

[`examples/offline_payments.rs`](../examples/offline_payments.rs) has Bob pay Alice while she is
offline, on the regtest services the tests use. It needs Docker with the compose plugin.

1. Start the services (bitcoind, indexers, proxy).
   ```sh
   tests/regtest.sh start
   ```
2. Run the example.
   ```sh
   cargo run --example offline_payments --features bip353
   ```
   - Alice creates her profile and goes offline. The example prints the profile's URI, and the
     DNS record that would publish it under a name.
   - Bob funds his wallet, creates UTXOs large enough for the profile, issues 1000 tokens and pays
     Alice 100 of them. A block is mined to confirm the payment.
   - Alice comes back online, syncs, finds the payment and receives it. Balances: Bob 900,
     Alice 100.
3. Stop the services.
   ```sh
   tests/regtest.sh stop
   ```

### Paying a name

Alice restores the same (public, regtest-only) seed on every run, so her profile never changes and
can be published once in DNS. Add the record the example prints to a DNSSEC-signed zone, then pass
the name:

```sh
cargo run --example offline_payments --features bip353 -- alice@yourdomain.com [dns-resolver]
```

Bob then resolves the name over DNS before paying, validating DNSSEC locally. The resolver
(`8.8.8.8:53` by default) only carries the queries: it can't forge records, but it sees the name.
The profile only points to local services, so a name published once works for anyone running the
example on their own regtest.

To try it without a domain of your own, `rgblib@aferris.dev` publishes this profile for testing, for
the time being:

```sh
cargo run --example offline_payments --features bip353 -- rgblib@aferris.dev
```

## Features

| Feature | Adds |
| --- | --- |
| `offline_payments` | Profiles, paying and receiving (implies `silent_payments`) |
| `bip353` | Resolving `user@domain` names to profiles, with DNSSEC validated locally (implies `offline_payments`) |

Both are enabled in the uniffi and C bindings.

## API

| Call | Side | What it does |
| --- | --- | --- |
| `Wallet::create_offline_profile(online, proxies, recipient_sats)` | Recipient | Creates the wallet's profile (it replaces the current one) |
| `OfflineProfile::to_uri` / `from_uri` | Both | Encode the profile as a BIP321 URI (`bitcoin:?rgbop=...`) |
| `OfflineProfile::to_json` / `from_json` | Both | Encode the profile as JSON |
| `OfflineProfile::txt_record(name, ttl)` | Recipient | The DNS record publishing the profile under a BIP353 name (`bip353`) |
| `resolve_offline_name(name, dns_resolver)` | Payer | Resolves a BIP353 name to a profile, with its DNSSEC proof (`bip353`) |
| `Wallet::pay_offline_profile(online, profile, asset_id, amount, fee_rate, min_confirmations)` | Payer | Pays the profile, storing the proof on its proxies before broadcasting |
| `Wallet::sync_offline_payments(online)` | Recipient | Scans new blocks, fetches the pending proofs and receives the valid payments |
| `Wallet::list_offline_payments()` | Recipient | The payments found so far, with their status |

A payment found on chain is `ProofPending` until its proof is fetched and validated, then
`Received`, or `Invalid` if the proof can't be accepted (its `details` say why). A pending
payment is retried on every sync.

In the bindings, the calls have the same names (`rgblib_` prefix in C, where objects are JSON
strings).

## Requirements

- **Large enough UTXOs.** A payment's output holds the profile's `recipient_sats` (at least 10,000),
  and like the fees they come from the payer's colorable UTXOs. rgb-lib creates 1,000-sat UTXOs by
  default: create bigger ones (e.g. `create_utxos(online, false, Some(3), Some(100_000), ...)`).
- **A Bitcoin Core or Esplora indexer** for the recipient: scanning needs whole blocks, which
  Electrum doesn't serve. Payers can use any indexer.
- **Proxies supporting protocol v1.0**, open to uploads (no proxy authentication).
- Assets of the NIA schema only.

Only blocks after a wallet's first profile are scanned. A wallet keeps its replaced profiles, as
payers may still use them (for instance from a cached DNS record): payments to any of them are
received.

## Tests

The integration tests are in `src/wallet/test/offline_payments.rs`:

| Test | Checks |
| --- | --- |
| `success` | A payment is found and received by an offline recipient, which pays it on to another profile |
| `fail` | Invalid amounts, profiles and unreachable proxies fail before anything is reserved |
| `replaced_profiles` | Payments to a replaced profile are received; sats no profile asks for are refused |
| `missing_proof` | A payment whose proof was deleted from the proxies stays pending |

```sh
cargo test --all-features --lib -- wallet::test::offline_payments offline_payments::
```

The unit tests (`offline_payments::`) need no services. `offline_payments::names::tests::live_dnssec`
resolves a real name and is ignored by default (`-- --ignored` to run it).

## Limitations

- Regtest only, like silent payments.
- Payer receipts (§12 of the specification) aren't implemented.
- No RBF: a payment can't be fee-bumped.
- The recipient doesn't mark proofs as retrieved on the proxies nor delete them.
