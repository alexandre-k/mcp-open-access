//! What a Lightning invoice (BOLT11) says of itself.

/// The parts of an invoice that a server has to check before it asks anyone to pay it.
/// The signature is not checked: the payer's wallet does that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bolt11 {
    /// `mainnet`, `testnet`, `signet` or `regtest`.
    pub network: &'static str,
    /// Thousandths of a satoshi; `None` when the payer chooses.
    pub msat: Option<u64>,
    /// The payment hash. The payer gets the preimage that leads to it.
    pub hash: [u8; 32],
}

/// bech32's checksum over the prefix and the data: 1 when it is right.
pub(super) fn checksum(hrp: &str, words: impl Iterator<Item = u8>) -> u32 {
    let hrp = || hrp.bytes();
    hrp().map(|b| b >> 5).chain([0]).chain(hrp().map(|b| b & 31)).chain(words).fold(1u32, |c, v| {
        let top = c >> 25;
        [0x3b6a_57b2u32, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3]
            .iter()
            .enumerate()
            .fold(((c & 0x1ff_ffff) << 5) ^ u32::from(v), |c, (i, g)| if (top >> i) & 1 == 1 { c ^ g } else { c })
    })
}

impl Bolt11 {
    /// Read an invoice. `None` when it is not one, or a letter of it is wrong.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        const CHARSET: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
        let s = s.to_ascii_lowercase();
        let (hrp, data) = s.rsplit_once('1')?;
        let words: Vec<u8> = data.chars().map(|c| CHARSET.find(c).map(|i| i as u8)).collect::<Option<_>>()?;
        if checksum(hrp, words.iter().copied()) != 1 {
            return None;
        }
        let hrp = hrp.strip_prefix("ln")?;
        // The longer names first: "tbs" starts with "tb".
        let (network, amount) = [("bcrt", "regtest"), ("tbs", "signet"), ("tb", "testnet"), ("bc", "mainnet")]
            .iter()
            .find_map(|(p, n)| hrp.strip_prefix(p).map(|a| (*n, a)))?;
        let msat = if amount.is_empty() {
            None
        } else {
            // Bitcoin, with m, u, n or p for thousandths, millionths and so on.
            let digits = amount.trim_end_matches(|c: char| !c.is_ascii_digit());
            let n: u64 = digits.parse().ok()?;
            Some(match &amount[digits.len()..] {
                "" => n.checked_mul(100_000_000_000)?,
                "m" => n.checked_mul(100_000_000)?,
                "u" => n.checked_mul(100_000)?,
                "n" => n.checked_mul(100)?,
                "p" if n.is_multiple_of(10) => n / 10,
                _ => return None,
            })
        };
        // Seven words of time, then tagged fields; at the end a signature (104) and the checksum (6).
        let mut fields = words.get(7..words.len().checked_sub(110)?)?;
        while let [tag, a, b, rest @ ..] = fields {
            let (field, next) = rest.split_at_checked(usize::from(*a) * 32 + usize::from(*b))?;
            if *tag == 1 && field.len() == 52 {
                let mut hash = [0u8; 32];
                for (i, bit) in field.iter().flat_map(|w| (0..5).rev().map(move |k| (w >> k) & 1)).take(256).enumerate() {
                    hash[i / 8] |= bit << (7 - i % 8);
                }
                return Some(Bolt11 { network, msat, hash });
            }
            fields = next;
        }
        None
    }
}
