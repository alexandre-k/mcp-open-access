//! BOLT11 Lightning invoice parsing and cryptographic verification helpers.

use lightning_invoice::{Bolt11Invoice, Bolt11InvoiceDescriptionRef, Currency};
use std::time::Duration;

use crate::core::{CoreError, Network};

/// Default clock skew tolerance when checking invoice creation timestamps (seconds).
pub const DEFAULT_CLOCK_SKEW_SECS: i64 = 60;

/// Extracted and signature-verified fields from a BOLT11 invoice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bolt11Details {
    pub network: Network,
    pub amount_msat: Option<u64>,
    pub payment_hash: [u8; 32],
    pub description_hash: Option<[u8; 32]>,
    pub description: Option<String>,
    pub payee_pubkey: String,
    pub created_at: i64,
    pub expiry_secs: i64,
    pub expires_at: i64,
}

/// Parses a BOLT11 invoice, verifies its secp256k1 signature, and checks timestamps.
pub fn parse_and_verify_bolt11(
    bolt11: &str,
    now_secs: i64,
    max_clock_skew_secs: i64,
) -> Result<Bolt11Details, CoreError> {
    let invoice: Bolt11Invoice = bolt11
        .trim()
        .parse()
        .map_err(|e| CoreError::InvalidBolt11(format!("decode failed: {e}")))?;

    invoice
        .check_signature()
        .map_err(|e| CoreError::InvalidBolt11(format!("invalid signature: {e}")))?;

    let network = match invoice.currency() {
        Currency::Bitcoin => Network::BitcoinMainnet,
        Currency::BitcoinTestnet => Network::BitcoinTestnet3,
        Currency::Signet => Network::BitcoinSignet,
        Currency::Regtest => Network::BitcoinRegtest,
        Currency::Simnet => {
            return Err(CoreError::InvalidBolt11("unsupported simnet currency".into()));
        }
    };

    let (description_hash, description) = match invoice.description() {
        Bolt11InvoiceDescriptionRef::Hash(h) => (Some(*h.0.as_ref()), None),
        Bolt11InvoiceDescriptionRef::Direct(d) => (None, Some(d.to_string())),
    };

    let secs = |d: Duration| i64::try_from(d.as_secs()).unwrap_or(i64::MAX);
    let created_at = secs(invoice.duration_since_epoch());
    let expiry_secs = secs(invoice.expiry_time());
    let expires_at = created_at.saturating_add(expiry_secs);

    if created_at > now_secs.saturating_add(max_clock_skew_secs) {
        return Err(CoreError::InvalidBolt11("invoice created in the future".into()));
    }
    if expires_at <= now_secs {
        return Err(CoreError::InvalidBolt11("invoice expired".into()));
    }

    Ok(Bolt11Details {
        network,
        amount_msat: invoice.amount_milli_satoshis(),
        payment_hash: *invoice.payment_hash().as_ref(),
        description_hash,
        description,
        payee_pubkey: invoice.get_payee_pub_key().to_string(),
        created_at,
        expiry_secs,
        expires_at,
    })
}
