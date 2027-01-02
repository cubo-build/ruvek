// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Sanitized identifiers and pure-`std` SHA-256 path redaction for `ci::events`.

use std::fmt;
use std::str::FromStr;

use super::model::EventValidationError;

const OID_HEX_LEN: usize = 40;
const MAX_RULE_ID_LEN: usize = 128;

const SHA256_INIT: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Computes a lowercase 64-character hexadecimal SHA-256 digest using only `std`.
pub(crate) fn sha256_hex(input: &[u8]) -> String {
    let mut state = SHA256_INIT;
    let bit_len = (input.len() as u64).wrapping_mul(8);

    let (full_chunks, remainder) = input.as_chunks::<64>();
    for chunk in full_chunks {
        compress(&mut state, chunk);
    }

    let mut tail = [0u8; 128];
    tail[..remainder.len()].copy_from_slice(remainder);
    tail[remainder.len()] = 0x80;

    let final_len = if remainder.len() < 56 { 64 } else { 128 };
    tail[final_len - 8..final_len].copy_from_slice(&bit_len.to_be_bytes());

    let (tail_blocks, _) = tail[..final_len].as_chunks::<64>();
    for block in tail_blocks {
        compress(&mut state, block);
    }

    let mut out = String::with_capacity(64);
    for word in state {
        use std::fmt::Write as _;
        let _ = write!(out, "{word:08x}");
    }
    out
}

fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    let (words, _) = block.as_chunks::<4>();
    for (i, &chunk) in words.iter().enumerate() {
        w[i] = u32::from_be_bytes(chunk);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// SHA-256 redacted repository path identifier.
///
/// Stores only the 64-character lowercase hexadecimal digest of the normalized path so raw paths
/// can never leak into reports, structured outputs, logs, or errors.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedactedPath(String);

impl RedactedPath {
    /// Hashes a repository-relative path into an opaque [`RedactedPath`].
    #[must_use]
    pub fn from_path(path: &str) -> Self {
        let normalized = path.trim_start_matches("./");
        Self(sha256_hex(normalized.as_bytes()))
    }

    /// Returns the 64-character lowercase hexadecimal SHA-256 digest of the path.
    #[must_use]
    pub fn sha256_hex(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RedactedPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sha256:{}", self.0)
    }
}

impl fmt::Debug for RedactedPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RedactedPath(sha256:{})", self.0)
    }
}

/// A validated 40-character lowercase hexadecimal Git object ID (blob or gitlink commit).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlobOid(String);

impl BlobOid {
    /// Parses `text`, accepting only a full 40-character lowercase hexadecimal Git object ID.
    ///
    /// # Errors
    ///
    /// Returns [`EventValidationError::InvalidObjectId`] for abbreviated, uppercase, empty, or
    /// non-hexadecimal input without echoing raw untrusted content.
    pub fn parse(text: &str) -> Result<Self, EventValidationError> {
        let valid = text.len() == OID_HEX_LEN
            && text
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        if valid {
            Ok(Self(text.to_owned()))
        } else {
            Err(EventValidationError::InvalidObjectId)
        }
    }

    /// Returns `true` if this OID is the all-zero Git null object ID.
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.0.bytes().all(|byte| byte == b'0')
    }

    /// Returns the validated 40-character lowercase hexadecimal object ID string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for BlobOid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for BlobOid {
    type Err = EventValidationError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}

/// A validated and SHA-256 redacted scanner or policy rule identifier.
///
/// Validates that the raw rule identifier is `1..=128` safe ASCII characters (`[A-Za-z0-9._-]`)
/// and immediately hashes it so raw rule names can never carry synthetic markers into text,
/// structured JSON, logs, or `Debug` output.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RuleId(String);

impl RuleId {
    /// Parses and redacts a rule identifier (`1..=128` ASCII alphanumeric, `-`, `_`, or `.`).
    ///
    /// # Errors
    ///
    /// Returns [`EventValidationError::InvalidRuleId`] when the identifier is empty, too long, or
    /// contains disallowed characters, without echoing the rejected text.
    pub fn parse(text: &str) -> Result<Self, EventValidationError> {
        if text.is_empty()
            || text.len() > MAX_RULE_ID_LEN
            || !text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(EventValidationError::InvalidRuleId);
        }
        Ok(Self(sha256_hex(text.as_bytes())))
    }

    /// Returns the 64-character lowercase hexadecimal SHA-256 digest of the validated rule ID.
    #[must_use]
    pub fn sha256_hex(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sha256:{}", self.0)
    }
}

impl fmt::Debug for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RuleId(sha256:{})", self.0)
    }
}

impl FromStr for RuleId {
    type Err = EventValidationError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}
