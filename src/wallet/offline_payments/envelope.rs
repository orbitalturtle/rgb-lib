//! Context, key schedule and encrypted envelope (§8), extended with the proxy v1.0 identifiers and
//! keys.

use bdk_wallet::bitcoin::secp256k1::PublicKey;
use chacha20poly1305::aead::Payload;

use super::*;

/// Envelope version byte.
const ENVELOPE_VERSION: u8 = 0x00;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const MIN_ENVELOPE_LEN: usize = 1 + NONCE_LEN + TAG_LEN;
/// Largest envelope, holding the largest package.
pub(crate) const MAX_ENVELOPE_LEN: usize = MIN_ENVELOPE_LEN + MAX_PACKAGE_SIZE;

/// The 135-byte payment context `C` (§8), bound into every derived key and the AEAD.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Context(pub(crate) [u8; 135]);

impl Context {
    /// `genesis` and `txid` are the displayed hex strings, used in displayed byte order.
    pub(crate) fn new(
        genesis: &str,
        txid: &str,
        vout: u32,
        scan: &PublicKey,
        spend: &PublicKey,
    ) -> Result<Self, Error> {
        let g = hex_exact(genesis, 32, "genesis").map_err(invalid_proof)?;
        let t = hex_exact(txid, 32, "txid").map_err(invalid_proof)?;
        let mut c = [0u8; 135];
        c[1..33].copy_from_slice(&g);
        c[33..65].copy_from_slice(&t);
        c[65..69].copy_from_slice(&vout.to_be_bytes());
        c[69..102].copy_from_slice(&scan.serialize());
        c[102..135].copy_from_slice(&spend.serialize());
        Ok(Self(c))
    }
}

/// Everything derived from the shared point `S` for one payment.
pub(crate) struct PaymentKeys {
    /// AEAD key of the package
    pub(crate) payload_key: [u8; 32],
    /// Proxy invoice ID (a secret lookup capability, replacing the specification's
    /// `recipient_id`)
    pub(crate) invoice_id: String,
    /// Ed25519 key of the proxy invoice (authenticates `transfer.retrieved`)
    pub(crate) invoice_key: SigningKey,
    /// Ed25519 key of the proxy sender (signs `consignment.post`)
    pub(crate) sender_key: SigningKey,
    /// Proxy transfer ID, as the proxy derives it from the invoice ID and the sender key
    pub(crate) transfer_id: String,
}

impl PaymentKeys {
    pub(crate) fn derive(shared: &PublicKey, ctx: &Context) -> Self {
        let salt = sha256_digest(format!("{OFFLINE_PROTOCOL}/kdf").as_bytes());
        let hk = Hkdf::<Sha256>::new(Some(&salt), &shared.serialize());
        let expand = |label: &str| -> [u8; 32] {
            let mut info = Vec::with_capacity(label.len() + 1 + ctx.0.len());
            info.extend_from_slice(label.as_bytes());
            info.push(0x00);
            info.extend_from_slice(&ctx.0);
            let mut out = [0u8; 32];
            hk.expand(&info, &mut out)
                .expect("32 bytes is a valid HKDF length");
            out
        };
        let invoice_id = hex::encode(expand("mailbox"));
        let invoice_key = SigningKey::from_bytes(&expand("invoice-key"));
        let sender_key = SigningKey::from_bytes(&expand("sender-key"));
        let transfer_id = transfer_id(
            &invoice_id,
            &hex::encode(sender_key.verifying_key().to_bytes()),
        );
        Self {
            payload_key: expand("payload"),
            invoice_id,
            invoice_key,
            sender_key,
            transfer_id,
        }
    }

    pub(crate) fn sender_pk_hex(&self) -> String {
        hex::encode(self.sender_key.verifying_key().to_bytes())
    }

    pub(crate) fn invoice_pk_hex(&self) -> String {
        hex::encode(self.invoice_key.verifying_key().to_bytes())
    }
}

/// Encrypt a package once (§8): `0x00 || nonce || ciphertext || tag`.
pub(crate) fn seal(plaintext: &[u8], key: &[u8; 32], ctx: &Context) -> Result<Vec<u8>, Error> {
    if plaintext.len() > MAX_PACKAGE_SIZE {
        return Err(invalid_proof("package above the maximum size"));
    }
    let mut nonce = [0u8; NONCE_LEN];
    SysRng
        .try_fill_bytes(&mut nonce)
        .expect("OS randomness source unavailable");
    let cipher = XChaCha20Poly1305::new_from_slice(key).expect("32-byte key");
    let ct = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plaintext,
                aad: &ctx.0,
            },
        )
        .expect("package size is within XChaCha20-Poly1305 limits");
    let mut out = Vec::with_capacity(1 + NONCE_LEN + ct.len());
    out.push(ENVELOPE_VERSION);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Check bounds and version, then authenticate and decrypt. No plaintext escapes on failure.
pub(crate) fn open(envelope: &[u8], key: &[u8; 32], ctx: &Context) -> Result<Vec<u8>, Error> {
    if envelope.len() < MIN_ENVELOPE_LEN || envelope.len() > MAX_ENVELOPE_LEN {
        return Err(invalid_proof(format!("envelope length {}", envelope.len())));
    }
    if envelope[0] != ENVELOPE_VERSION {
        return Err(invalid_proof(format!("envelope version {}", envelope[0])));
    }
    let nonce: [u8; NONCE_LEN] = envelope[1..1 + NONCE_LEN].try_into().expect("checked");
    let cipher = XChaCha20Poly1305::new_from_slice(key).expect("32-byte key");
    cipher
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: &envelope[1 + NONCE_LEN..],
                aad: &ctx.0,
            },
        )
        .map_err(|_| invalid_proof("envelope decryption failed"))
}

#[cfg(test)]
mod tests {
    use super::*;

    use bdk_wallet::bitcoin::secp256k1::{SecretKey, rand::thread_rng};

    fn setup() -> (PublicKey, Context) {
        let secp = Secp256k1::new();
        let mut rng = thread_rng();
        let s = SecretKey::new(&mut rng).public_key(&secp);
        let scan = SecretKey::new(&mut rng).public_key(&secp);
        let spend = SecretKey::new(&mut rng).public_key(&secp);
        let ctx = Context::new(&"11".repeat(32), &"22".repeat(32), 1, &scan, &spend).unwrap();
        (s, ctx)
    }

    #[test]
    fn roundtrip_and_tamper() {
        let (s, ctx) = setup();
        let keys = PaymentKeys::derive(&s, &ctx);
        let env = seal(b"package", &keys.payload_key, &ctx).unwrap();
        assert_eq!(env.len(), MIN_ENVELOPE_LEN + 7);
        assert_eq!(open(&env, &keys.payload_key, &ctx).unwrap(), b"package");
        // re-encryption yields a different object (fresh nonce)
        assert_ne!(seal(b"package", &keys.payload_key, &ctx).unwrap(), env);
        // flipped ciphertext bit
        let mut bad = env.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(open(&bad, &keys.payload_key, &ctx).is_err());
        // a different context (e.g. another vout) is refused through the AAD
        let mut other = ctx.clone();
        other.0[68] ^= 1;
        assert!(open(&env, &keys.payload_key, &other).is_err());
        // unknown version, truncated envelope
        let mut bad = env.clone();
        bad[0] = 1;
        assert!(open(&bad, &keys.payload_key, &ctx).is_err());
        assert!(open(&env[..MIN_ENVELOPE_LEN - 1], &keys.payload_key, &ctx).is_err());
    }

    #[test]
    fn keys_bind_to_context_and_parity() {
        let (s, ctx) = setup();
        let a = PaymentKeys::derive(&s, &ctx);
        let mut ctx2 = ctx.clone();
        ctx2.0[40] ^= 1;
        let b = PaymentKeys::derive(&s, &ctx2);
        assert_ne!(a.invoice_id, b.invoice_id);
        assert_ne!(a.payload_key, b.payload_key);
        // S and -S share x but must derive different keys (§8 keeps the parity)
        let neg = s.negate(&Secp256k1::new());
        assert_ne!(PaymentKeys::derive(&neg, &ctx).payload_key, a.payload_key);
        assert_eq!(
            a.transfer_id,
            transfer_id(&a.invoice_id, &a.sender_pk_hex())
        );
    }
}
