//! The JSON shapes shared with the web vault, and the rules for how bytes and
//! ids are written in them.
//!
//! * Ids are 32 lower-case hexadecimal characters ([`hex16`]).
//! * Other bytes are base64url without padding, strict: no `=`, no `+` or `/`,
//!   no white space, no spare bits ([`b64url`]).
//! * Integers are whole numbers no larger than [`MAX_JSON_INT`], the largest
//!   one a JavaScript number holds exactly. A larger one is refused on input.
//! * Times are Unix seconds.
//! * A shape that comes from a client refuses unknown fields and repeated
//!   fields. Optional fields are left out when empty, so a shape written back
//!   is the text it came from.
//! * Fields with a fixed size in the protocol (the OPAQUE messages, the
//!   tombstone) are refused at parse time when they have another size. The
//!   refusal carries the code the server answers with, as `"<code>: <detail>"`
//!   in the message; [`refusal_code`] reads it.
//!
//! `tests/fixtures/wire/` holds one example of every shape and `invalid.json`
//! lists inputs that must be refused, with the layer that refuses them and the
//! code of the answer. The Rust tests in `tests/wire_contract.rs` and the web
//! tests in `web/test/unit/wire.test.mjs` read the same files, so the two sides
//! cannot drift apart.
//!
//! The types that carry ciphertext, tags, OPAQUE messages or codes have a
//! `Debug` that prints `[redacted]`, so a stray `{:?}` in a log line shows no
//! bytes.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

/// Why a value from the wire was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum WireError {
    /// Not strict base64url without padding.
    Base64,
    /// Not 32 lower-case hexadecimal characters.
    Hex,
    /// Decoded to the wrong number of bytes.
    Length {
        /// What the field must have.
        expected: usize,
        /// What it had.
        got: usize,
    },
    /// A field that is missing, repeated or not allowed with the others.
    Field(&'static str),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WireError::Base64 => f.write_str("not base64url without padding"),
            WireError::Hex => f.write_str("not 32 lower-case hexadecimal characters"),
            WireError::Length { expected, got } => {
                write!(f, "expected {expected} bytes, got {got}")
            }
            WireError::Field(name) => write!(f, "field {name} is wrong"),
        }
    }
}

impl std::error::Error for WireError {}

impl WireError {
    /// The code of the answer: always `bad_request`. A caller with a better
    /// code (a hand-over code is `handoff_invalid`) maps the error itself.
    pub const fn code(&self) -> &'static str {
        "bad_request"
    }
}

/// The largest integer on the wire: 2^53 - 1, the largest whole number a
/// JavaScript number holds exactly. A client that sends more is refused.
pub const MAX_JSON_INT: u64 = (1 << 53) - 1;

/// The longest device name, in characters.
pub const DEVICE_NAME_MAX_CHARS: usize = 64;

/// The length of a hand-over code as text: 32 bytes in base64url.
pub const HANDOFF_CODE_CHARS: usize = 43;

/// The length of a hand-over code in bytes.
pub const HANDOFF_CODE_BYTES: usize = 32;

/// The longest `next` of a hand-over, in characters.
pub const NEXT_MAX_CHARS: usize = 512;

/// The most operations in one batch.
pub const MAX_BATCH_OPS: usize = 100;

/// The largest body of a batch, in bytes.
pub const MAX_BATCH_BYTES: usize = 6 * 1024 * 1024;

/// The largest body of a request that carries a proof (`Ferret-Proof`), in
/// bytes. The body is read as raw bytes up to this size and only parsed once
/// the proof has been checked.
///
/// Spec: Fase 1 § 4.6 (the proof is bound to the exact body).
pub const MAX_SIGNED_BODY: usize = 256 * 1024;

/// The length of a challenge nonce (`Ferret-Nonce`) in bytes.
///
/// Spec: Fase 1 § 4.6 (`nonce (32 bytes)`).
pub const NONCE_LEN: usize = 32;

/// The length of a proof (`Ferret-Proof`, an Ed25519 signature) in bytes.
///
/// Spec: Fase 1 § 4.6.
pub const PROOF_LEN: usize = 64;

/// The length of the wrap of a password in bytes: nonce 24, vault key 32, tag
/// 16 and the key commitment 32.
///
/// Spec: Fase 1 § 4.3 (key commitment, F-25).
pub const PASSWORD_WRAP_LEN: usize = 104;

/// The length of the wrap of a recovery key in bytes: nonce 24, vault key 32
/// and tag 16.
///
/// Spec: Fase 1 § 4.3.
pub const RECOVERY_WRAP_LEN: usize = 72;

/// The words a session scope has on the wire.
///
/// Spec: Fase 1 § 6.3 (the reset session) and § 4.6 (a session before 2FA).
pub const SESSION_SCOPES: &[&str] = &["full", "pending_2fa", "account_reset", "unverified"];

/// The scope a redeemed sign-in code gives.
pub const REDEEM_SCOPE: &str = "account_reset";

/// The most entries in a checkpoint.
pub const MAX_CHECKPOINT_ENTRIES: usize = 50_000;

/// The size of one checkpoint entry in bytes: the item id (16), the revision
/// (8) and the hash of the envelope (32).
pub const CHECKPOINT_ENTRY_LEN: usize = 56;

/// The code of the `409` answer to a write that names another `restore_epoch`
/// than the one the vault has.
pub const RESTORE_EPOCH_CHANGED: &str = "restore_epoch_changed";

/// The seconds an access token of a device lives (`expires_in`).
///
/// Spec: Fase 1 § 7.6 (short-lived access tokens, 15 minutes).
pub const ACCESS_TOKEN_SECS: u32 = 900;

/// The length of a device token on the wire: 32 bytes as base64url without
/// padding.
pub const TOKEN_CHARS: usize = 43;

/// The most devices with tokens one account may have at once.
///
/// Spec: Fase 1 § 8.2 (quotas per account: 20 devices).
pub const MAX_DEVICES: usize = 20;

/// The most rows in a list of devices ([`DevicesRes`]): the devices with
/// tokens and the browsers with a session.
pub const MAX_DEVICE_LIST: usize = 200;

/// The length of an invitation token on the wire: the kit's token, 43
/// characters of base62 (`0-9`, `A-Z`, `a-z`), about 256 bits.
///
/// Spec: Fase 1 § 1 (Invitation), § 4.2 (registration with an invitation).
pub const INVITE_CHARS: usize = 43;

// The kit makes the tokens; the wire takes exactly its length.
const _: () = assert!(INVITE_CHARS == vole_kit::auth::invites::TOKEN_LEN);

/// The most events in one page of the account log ([`AccountEventsRes`]).
///
/// Spec: Fase 1 § 11 (the account log, `limit` 1 to 100).
pub const MAX_EVENTS_PAGE: usize = 100;

/// The most characters of an administrator's e-mail where the wire names one:
/// `actor_name` in the account log and `invited_by` in the check of an
/// invitation. Empty is allowed: no administrator, or one whose account is
/// gone.
pub const MAX_ACTOR_NAME: usize = 254;

/// The most characters of the kind of an event in the account log.
const EVENT_KIND_MAX_CHARS: usize = 64;

/// The words a platform has on the wire, in the order of [`PlatformJson`].
pub const PLATFORMS: &[&str] = &[
    "windows", "macos", "linux", "android", "ios", "chromeos", "other",
];

/// The code of the answer for a refusal that came out of parsing `message`.
///
/// A field with a fixed size refuses with a message that starts with
/// `"<code>: "` (for example `malformed_ke1`). Every other refusal (unknown or
/// repeated field, wrong type, bad base64url, bad id, integer out of range) is
/// `bad_request`.
pub fn refusal_code(message: &str) -> &'static str {
    message
        .split_once(": ")
        .and_then(|(code, _)| ERROR_CODES.iter().copied().find(|c| *c == code))
        .unwrap_or("bad_request")
}

/// Strict base64url without padding.
pub mod b64url {
    use super::WireError;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    /// Writes `bytes` as base64url without padding.
    pub fn encode(bytes: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(bytes)
    }

    /// Reads base64url without padding. Padding, the standard alphabet (`+`
    /// and `/`), white space and non-zero spare bits are all refused.
    pub fn decode(text: &str) -> Result<Vec<u8>, WireError> {
        URL_SAFE_NO_PAD.decode(text).map_err(|_| WireError::Base64)
    }
}

/// An id as 32 lower-case hexadecimal characters.
pub mod hex16 {
    use super::WireError;

    const DIGITS: &[u8; 16] = b"0123456789abcdef";

    /// Writes an id as 32 lower-case hexadecimal characters.
    pub fn encode(id: &[u8; 16]) -> String {
        let mut out = String::with_capacity(32);
        for byte in id {
            out.push(char::from(DIGITS[usize::from(byte >> 4)]));
            out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
        }
        out
    }

    fn nibble(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        }
    }

    /// Reads an id. Exactly 32 lower-case hexadecimal characters; upper case,
    /// white space, a prefix and any other length are refused.
    pub fn decode(text: &str) -> Result<[u8; 16], WireError> {
        let bytes = text.as_bytes();
        if bytes.len() != 32 {
            return Err(WireError::Hex);
        }
        let mut out = [0u8; 16];
        let (pairs, _) = bytes.as_chunks::<2>();
        for (slot, pair) in out.iter_mut().zip(pairs) {
            let high = nibble(pair[0]).ok_or(WireError::Hex)?;
            let low = nibble(pair[1]).ok_or(WireError::Hex)?;
            *slot = (high << 4) | low;
        }
        Ok(out)
    }
}

/// Decodes base64url that must hold exactly `N` bytes.
fn fixed<const N: usize>(text: &str) -> Result<[u8; N], WireError> {
    let bytes = b64url::decode(text)?;
    let got = bytes.len();
    <[u8; N]>::try_from(bytes).map_err(|_| WireError::Length { expected: N, got })
}

/// `#[serde(with = "serde_b64")]` for `Vec<u8>`: base64url.
pub mod serde_b64 {
    use super::{Deserialize, Deserializer, Serializer, b64url, de};

    /// Writes bytes as base64url.
    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&b64url::encode(bytes))
    }

    /// Reads strict base64url.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(deserializer)?;
        b64url::decode(&text).map_err(de::Error::custom)
    }
}

/// `#[serde(with = "serde_b64_opt")]` for `Option<Vec<u8>>`. Pair it with
/// `default` and `skip_serializing_if = "Option::is_none"`.
pub mod serde_b64_opt {
    use super::{Deserialize, Deserializer, Serializer, b64url, de};

    /// Writes bytes as base64url, or `null`.
    pub fn serialize<S: Serializer>(
        bytes: &Option<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match bytes {
            Some(bytes) => serializer.serialize_str(&b64url::encode(bytes)),
            None => serializer.serialize_none(),
        }
    }

    /// Reads strict base64url, or `null`.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .map(|text| b64url::decode(&text).map_err(de::Error::custom))
            .transpose()
    }
}

/// Decodes base64url that must hold exactly `len` bytes; a refusal carries
/// `code` (see [`refusal_code`]).
fn decode_len(text: &str, len: usize, code: &str) -> Result<Vec<u8>, String> {
    let bytes = b64url::decode(text).map_err(|_| format!("{code}: not base64url"))?;
    if bytes.len() != len {
        return Err(format!("{code}: expected {len} bytes, got {}", bytes.len()));
    }
    Ok(bytes)
}

/// A `#[serde(with = ...)]` module for a `Vec<u8>` of one fixed size.
macro_rules! fixed_len_b64 {
    ($(#[$meta:meta])* $name:ident, $len:expr, $code:literal) => {
        $(#[$meta])*
        pub mod $name {
            use super::{Deserialize, Deserializer, Serializer, b64url, decode_len, de};

            /// Writes bytes as base64url.
            pub fn serialize<S: Serializer>(
                bytes: &[u8],
                serializer: S,
            ) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&b64url::encode(bytes))
            }

            /// Reads strict base64url of exactly the size; another size is
            /// refused with the code of the field.
            pub fn deserialize<'de, D: Deserializer<'de>>(
                deserializer: D,
            ) -> Result<Vec<u8>, D::Error> {
                let text = String::deserialize(deserializer)?;
                decode_len(&text, $len, $code).map_err(de::Error::custom)
            }
        }
    };
}

fixed_len_b64!(
    /// The first OPAQUE login message: 96 bytes, `malformed_ke1`.
    serde_ke1, 96, "malformed_ke1"
);
fixed_len_b64!(
    /// The second OPAQUE login message: 320 bytes.
    serde_ke2, 320, "bad_request"
);
fixed_len_b64!(
    /// The third OPAQUE login message: 64 bytes, `malformed_ke3`.
    serde_ke3, 64, "malformed_ke3"
);
fixed_len_b64!(
    /// The OPAQUE registration request: 32 bytes, `malformed_registration_request`.
    serde_reg_request, 32, "malformed_registration_request"
);
fixed_len_b64!(
    /// The OPAQUE registration response: 64 bytes.
    serde_reg_response, 64, "bad_request"
);
fixed_len_b64!(
    /// The OPAQUE registration record: 192 bytes, `malformed_registration_record`.
    serde_reg_record, 192, "malformed_registration_record"
);
fixed_len_b64!(
    /// The wrap of a password: 104 bytes, `bad_request`.
    serde_password_wrap, 104, "bad_request"
);
fixed_len_b64!(
    /// The wrap of a recovery key: 72 bytes, `bad_request`.
    serde_recovery_wrap, 72, "bad_request"
);

/// `#[serde(with = "serde_reg_request_b32")]` for `[u8; 32]`: the OPAQUE
/// registration request as a fixed array, `malformed_registration_request` for
/// any other size.
pub mod serde_reg_request_b32 {
    use super::{Deserialize, Deserializer, Serializer, b64url, de, decode_len};

    /// Writes 32 bytes as base64url.
    pub fn serialize<S: Serializer>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&b64url::encode(bytes))
    }

    /// Reads strict base64url of exactly 32 bytes; another size is refused
    /// with the code of the field.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 32], D::Error> {
        let text = String::deserialize(deserializer)?;
        let bytes =
            decode_len(&text, 32, "malformed_registration_request").map_err(de::Error::custom)?;
        <[u8; 32]>::try_from(bytes)
            .map_err(|_| de::Error::custom("malformed_registration_request: expected 32 bytes"))
    }
}

/// `#[serde(with = "serde_tomb_opt")]` for `Option<Vec<u8>>`: a tombstone is
/// 40 bytes, else `tombstone_invalid`. Pair it with `default` and
/// `skip_serializing_if = "Option::is_none"`.
pub mod serde_tomb_opt {
    use super::{Deserialize, Deserializer, Serializer, b64url, de, decode_len};

    /// Writes a tombstone as base64url, or `null`.
    pub fn serialize<S: Serializer>(
        bytes: &Option<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match bytes {
            Some(bytes) => serializer.serialize_str(&b64url::encode(bytes)),
            None => serializer.serialize_none(),
        }
    }

    /// Reads a 40-byte tombstone, or `null`.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .map(|text| decode_len(&text, 40, "tombstone_invalid").map_err(de::Error::custom))
            .transpose()
    }
}

/// `#[serde(with = "serde_b32")]` for `[u8; 32]`: base64url of exactly 32
/// bytes.
pub mod serde_b32 {
    use super::{Deserialize, Deserializer, Serializer, b64url, de, fixed};

    /// Writes 32 bytes as base64url.
    pub fn serialize<S: Serializer>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&b64url::encode(bytes))
    }

    /// Reads strict base64url that decodes to 32 bytes.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 32], D::Error> {
        let text = String::deserialize(deserializer)?;
        fixed::<32>(&text).map_err(de::Error::custom)
    }
}

/// `#[serde(with = "serde_b32_opt")]` for `Option<[u8; 32]>`.
pub mod serde_b32_opt {
    use super::{Deserialize, Deserializer, Serializer, b64url, de, fixed};

    /// Writes 32 bytes as base64url, or `null`.
    pub fn serialize<S: Serializer>(
        bytes: &Option<[u8; 32]>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match bytes {
            Some(bytes) => serializer.serialize_str(&b64url::encode(bytes)),
            None => serializer.serialize_none(),
        }
    }

    /// Reads strict base64url that decodes to 32 bytes, or `null`.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<[u8; 32]>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .map(|text| fixed::<32>(&text).map_err(de::Error::custom))
            .transpose()
    }
}

/// Binary data as lower-case hexadecimal text of any even length: the form
/// in which the core writes the bytes of a request it signs (the body of
/// adding or removing a passkey method).
pub mod hex_text {
    use super::WireError;

    /// Reads lower-case hexadecimal text. An odd length, upper case, white
    /// space, a prefix and any other character are refused.
    pub fn decode(text: &str) -> Result<Vec<u8>, WireError> {
        fn nibble(c: u8) -> Result<u8, WireError> {
            match c {
                b'0'..=b'9' => Ok(c - b'0'),
                b'a'..=b'f' => Ok(c - b'a' + 10),
                _ => Err(WireError::Hex),
            }
        }
        let (pairs, rest) = text.as_bytes().as_chunks::<2>();
        if !rest.is_empty() {
            return Err(WireError::Hex);
        }
        pairs
            .iter()
            .map(|pair| Ok((nibble(pair[0])? << 4) | nibble(pair[1])?))
            .collect()
    }
}

/// `#[serde(with = "serde_hex16")]` for `[u8; 16]`: an id.
pub mod serde_hex16 {
    use super::{Deserialize, Deserializer, Serializer, de, hex16};

    /// Writes an id as 32 lower-case hexadecimal characters.
    pub fn serialize<S: Serializer>(id: &[u8; 16], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex16::encode(id))
    }

    /// Reads an id.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 16], D::Error> {
        let text = String::deserialize(deserializer)?;
        hex16::decode(&text).map_err(de::Error::custom)
    }
}

/// `#[serde(with = "serde_hex16_opt")]` for `Option<[u8; 16]>`.
pub mod serde_hex16_opt {
    use super::{Deserialize, Deserializer, Serializer, de, hex16};

    /// Writes an id, or `null`.
    pub fn serialize<S: Serializer>(
        id: &Option<[u8; 16]>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match id {
            Some(id) => serializer.serialize_str(&hex16::encode(id)),
            None => serializer.serialize_none(),
        }
    }

    /// Reads an id, or `null`.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<[u8; 16]>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .map(|text| hex16::decode(&text).map_err(de::Error::custom))
            .transpose()
    }
}

/// `deserialize_with = "u53::deserialize"` for integers: a whole number no
/// larger than [`MAX_JSON_INT`].
pub mod u53 {
    use super::{Deserialize, Deserializer, MAX_JSON_INT, de};

    /// Reads an integer and refuses one a JavaScript number cannot hold.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        let value = u64::deserialize(deserializer)?;
        if value > MAX_JSON_INT {
            return Err(de::Error::custom("integer larger than 2^53 - 1"));
        }
        Ok(value)
    }
}

/// `deserialize_with = "u53_opt::deserialize"` for `Option<u64>`: a whole
/// number no larger than [`MAX_JSON_INT`], or `null`. Pair it with `default`
/// and `skip_serializing_if = "Option::is_none"`.
pub mod u53_opt {
    use super::{Deserialize, Deserializer, MAX_JSON_INT, de};

    /// Reads an integer a JavaScript number can hold, or `null`.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<u64>, D::Error> {
        let value = Option::<u64>::deserialize(deserializer)?;
        if value.is_some_and(|n| n > MAX_JSON_INT) {
            return Err(de::Error::custom("integer larger than 2^53 - 1"));
        }
        Ok(value)
    }
}

/// `deserialize_with = "epoch_changed_code::deserialize"`: the `error` of a
/// `restore_epoch_changed` answer is that code and nothing else.
pub mod epoch_changed_code {
    use super::{Deserialize, Deserializer, RESTORE_EPOCH_CHANGED, de};

    /// Reads the code and refuses any other text.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
        let code = String::deserialize(deserializer)?;
        if code != RESTORE_EPOCH_CHANGED {
            return Err(de::Error::custom("error is not restore_epoch_changed"));
        }
        Ok(code)
    }
}

/// `deserialize_with = "stale_code::deserialize"`: the `error` of a stale
/// checkpoint answer is the code `checkpoint_stale` and nothing else.
pub mod stale_code {
    use super::{Deserialize, Deserializer, de};

    /// Reads the code and refuses any other text.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
        let code = String::deserialize(deserializer)?;
        if code != "checkpoint_stale" {
            return Err(de::Error::custom("error is not checkpoint_stale"));
        }
        Ok(code)
    }
}

/// Whether a character may not be in a device name: control characters, the
/// bidirectional controls (they can make one name read as another) and the
/// zero-width and invisible characters.
fn is_forbidden_in_name(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{61c}'
                | '\u{200b}'
                | '\u{200e}'
                | '\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'
                | '\u{2066}'..='\u{2069}'
                | '\u{feff}'
        )
}

/// `deserialize_with = "device_name::deserialize"`: an optional name of at most
/// [`DEVICE_NAME_MAX_CHARS`] characters with no control, bidirectional-control
/// or zero-width characters.
pub mod device_name {
    use super::{DEVICE_NAME_MAX_CHARS, Deserialize, Deserializer, de, is_forbidden_in_name};

    /// Reads an optional device name and refuses a long one.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<String>, D::Error> {
        let name = Option::<String>::deserialize(deserializer)?;
        if let Some(name) = &name
            && (name.chars().count() > DEVICE_NAME_MAX_CHARS
                || name.chars().any(is_forbidden_in_name))
        {
            return Err(de::Error::custom(
                "device name is too long or has forbidden characters",
            ));
        }
        Ok(name)
    }
}

/// `deserialize_with = "method_type::deserialize"`: 1 password, 2 recovery,
/// 3 passkey.
pub mod method_type {
    use super::{Deserialize, Deserializer, de};

    /// Reads a method type and refuses any other number.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u8, D::Error> {
        let value = u8::deserialize(deserializer)?;
        if !(1..=3).contains(&value) {
            return Err(de::Error::custom("method type is not 1, 2 or 3"));
        }
        Ok(value)
    }
}

/// `deserialize_with = "next_path::deserialize"`: 1 to [`NEXT_MAX_CHARS`]
/// characters.
pub mod next_path {
    use super::{Deserialize, Deserializer, NEXT_MAX_CHARS, de};

    /// Reads a `next` and refuses an empty or a long one.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
        let next = String::deserialize(deserializer)?;
        let chars = next.chars().count();
        if chars == 0 || chars > NEXT_MAX_CHARS {
            return Err(de::Error::custom("next is empty or too long"));
        }
        Ok(next)
    }
}

/// `deserialize_with = "session_scope::deserialize"`: one of
/// [`SESSION_SCOPES`].
pub mod session_scope {
    use super::{Deserialize, Deserializer, SESSION_SCOPES, de};

    /// Reads a scope and refuses any word that is not one of the four.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
        let scope = String::deserialize(deserializer)?;
        if !SESSION_SCOPES.contains(&scope.as_str()) {
            return Err(de::Error::custom("scope is not one of the four scopes"));
        }
        Ok(scope)
    }
}

/// `deserialize_with = "redeem_scope::deserialize"`: the `scope` of a redeemed
/// code is `account_reset` and nothing else.
pub mod redeem_scope {
    use super::{Deserialize, Deserializer, REDEEM_SCOPE, de};

    /// Reads the scope and refuses any other word.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
        let scope = String::deserialize(deserializer)?;
        if scope != REDEEM_SCOPE {
            return Err(de::Error::custom("scope is not account_reset"));
        }
        Ok(scope)
    }
}

/// Checks a device name: at most [`DEVICE_NAME_MAX_CHARS`] characters, none of
/// them a control, bidirectional-control or zero-width character, and not
/// empty unless `empty_ok`.
fn device_name_is_valid(name: &str, empty_ok: bool) -> bool {
    let chars = name.chars().count();
    (empty_ok || chars > 0)
        && chars <= DEVICE_NAME_MAX_CHARS
        && !name.chars().any(is_forbidden_in_name)
}

/// `deserialize_with = "device_name_required::deserialize"`: a name that must
/// be there, of 1 to [`DEVICE_NAME_MAX_CHARS`] characters, with the rules of
/// [`device_name`]. `""` is refused.
pub mod device_name_required {
    use super::{Deserialize, Deserializer, de, device_name_is_valid};

    /// Reads a device name and refuses an empty or a long one.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
        let name = String::deserialize(deserializer)?;
        if !device_name_is_valid(&name, false) {
            return Err(de::Error::custom(
                "device name is empty, too long or has forbidden characters",
            ));
        }
        Ok(name)
    }
}

/// `deserialize_with = "device_name_listed::deserialize"`: the name of a row in
/// a list of devices. The rules of [`device_name`], and `""` is allowed: a
/// browser that never gave a name has none.
pub mod device_name_listed {
    use super::{Deserialize, Deserializer, de, device_name_is_valid};

    /// Reads a device name, which may be empty, and refuses a long one.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
        let name = String::deserialize(deserializer)?;
        if !device_name_is_valid(&name, true) {
            return Err(de::Error::custom(
                "device name is too long or has forbidden characters",
            ));
        }
        Ok(name)
    }
}

/// `deserialize_with = "device_list::deserialize"`: at most
/// [`MAX_DEVICE_LIST`] devices.
pub mod device_list {
    use super::{Deserialize, Deserializer, DeviceJson, MAX_DEVICE_LIST, de};

    /// Reads the list and refuses a longer one.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<DeviceJson>, D::Error> {
        let devices = Vec::<DeviceJson>::deserialize(deserializer)?;
        if devices.len() > MAX_DEVICE_LIST {
            return Err(de::Error::custom("more than 200 devices"));
        }
        Ok(devices)
    }
}

/// `deserialize_with = "event_kind::deserialize"`: the kind of an event in the
/// account log, 1 to 64 characters of `a-z` and `_`. The set of kinds is open:
/// a later delivery adds kinds, and a client shows a kind it does not know as
/// another event.
pub mod event_kind {
    use super::{Deserialize, Deserializer, EVENT_KIND_MAX_CHARS, de};

    /// Reads a kind and refuses an empty, a long or a mixed-case one.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
        let kind = String::deserialize(deserializer)?;
        if kind.is_empty()
            || kind.len() > EVENT_KIND_MAX_CHARS
            || !kind.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        {
            return Err(de::Error::custom(
                "an event kind is 1 to 64 characters of a-z and _",
            ));
        }
        Ok(kind)
    }
}

/// `deserialize_with = "actor_name::deserialize"`: an administrator's e-mail of
/// at most [`MAX_ACTOR_NAME`] characters, or `""`.
pub mod actor_name {
    use super::{Deserialize, Deserializer, MAX_ACTOR_NAME, de};

    /// Reads a name, which may be empty, and refuses a long one.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
        let name = String::deserialize(deserializer)?;
        if name.chars().count() > MAX_ACTOR_NAME {
            return Err(de::Error::custom("a name has at most 254 characters"));
        }
        Ok(name)
    }
}

/// `deserialize_with = "event_list::deserialize"`: at most
/// [`MAX_EVENTS_PAGE`] events.
pub mod event_list {
    use super::{AccountEventJson, Deserialize, Deserializer, MAX_EVENTS_PAGE, de};

    /// Reads the page and refuses a longer one.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<AccountEventJson>, D::Error> {
        let events = Vec::<AccountEventJson>::deserialize(deserializer)?;
        if events.len() > MAX_EVENTS_PAGE {
            return Err(de::Error::custom("more than 100 events"));
        }
        Ok(events)
    }
}

macro_rules! redacted_debug {
    ($($ty:ident),+ $(,)?) => {$(
        impl fmt::Debug for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($ty), "([redacted])"))
            }
        }
    )+};
}

/// A sealed row: the manifest as it is sent and stored.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedRowJson {
    /// The revision of the row.
    #[serde(deserialize_with = "u53::deserialize")]
    pub rev: u64,
    /// The envelope.
    #[serde(with = "serde_b64")]
    pub envelope: Vec<u8>,
    /// The tag over the row.
    #[serde(with = "serde_b32")]
    pub tag: [u8; 32],
}

/// An unlock method: the vault key wrapped for one way of unlocking.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WrapJson {
    /// The id of the method.
    #[serde(with = "serde_hex16")]
    pub method_id: [u8; 16],
    /// 1 password, 2 recovery, 3 passkey.
    #[serde(deserialize_with = "method_type::deserialize")]
    pub method_type: u8,
    /// The generation of the key-encryption key.
    #[serde(deserialize_with = "u53::deserialize")]
    pub kek_generation: u64,
    /// The wrap: 104 bytes for a password, 72 for recovery.
    #[serde(with = "serde_b64")]
    pub wrap: Vec<u8>,
    /// The passkey credential, for a passkey.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_b64_opt"
    )]
    pub credential_id: Option<Vec<u8>>,
    /// The PRF salt, for a passkey.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_b32_opt"
    )]
    pub prf_salt: Option<[u8; 32]>,
    /// The authenticator model (its AAGUID, 32 lower-case hexadecimal
    /// characters), for a passkey. Display data: all zero is stored as it
    /// comes, and a passkey that was added without one has none.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_hex16_opt"
    )]
    pub aaguid: Option<[u8; 16]>,
    /// When the passkey method was added, in seconds since 1970, for a passkey.
    /// Display data for the list ("added"): the server could say anything, as
    /// it could with the AAGUID, and nothing relies on it. A request never has
    /// it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<u64>,
}

/// A checkpoint as it is uploaded with the first row of a vault.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointJson {
    /// The sequence number the checkpoint covers.
    #[serde(deserialize_with = "u53::deserialize")]
    pub seq: u64,
    /// The digest of `entries`.
    #[serde(with = "serde_b32")]
    pub digest: [u8; 32],
    /// The MAC over the checkpoint.
    #[serde(with = "serde_b32")]
    pub mac: [u8; 32],
    /// The entries: 56 bytes for each row.
    #[serde(with = "serde_b64")]
    pub entries: Vec<u8>,
}

/// The head of a checkpoint as `/changes` reports it: no entries.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointHeadJson {
    /// The sequence number the checkpoint covers.
    #[serde(deserialize_with = "u53::deserialize")]
    pub seq: u64,
    /// The digest of the entries.
    #[serde(with = "serde_b32")]
    pub digest: [u8; 32],
    /// The MAC over the checkpoint.
    #[serde(with = "serde_b32")]
    pub mac: [u8; 32],
}

/// `POST /api/auth/opaque/register/start`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterStartReq {
    /// The setup token, when the server asks for one (the first
    /// administrator).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup_token: Option<String>,
    /// The token of an invitation link (every later account). Never together
    /// with `setup_token`: the route refuses a body with both
    /// (`400 bad_request`). Left out when empty, so the body of the first
    /// administrator is the text it was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite: Option<InviteToken>,
    /// The login name.
    pub email: String,
    /// The OPAQUE registration request (32 bytes).
    #[serde(with = "serde_reg_request")]
    pub request: Vec<u8>,
}

/// The answer to [`RegisterStartReq`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterStartRes {
    /// Names this registration in `register/finish`.
    #[serde(with = "serde_hex16")]
    pub registration_id: [u8; 16],
    /// The id of the new account.
    #[serde(with = "serde_hex16")]
    pub account_id: [u8; 16],
    /// The id of the new vault.
    #[serde(with = "serde_hex16")]
    pub vault_id: [u8; 16],
    /// The OPAQUE registration response (64 bytes).
    #[serde(with = "serde_reg_response")]
    pub response: Vec<u8>,
    /// The key-stretching profile the client must use.
    pub ksf_profile: u8,
}

/// `POST /api/auth/opaque/register/finish`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterFinishReq {
    /// From [`RegisterStartRes`].
    #[serde(with = "serde_hex16")]
    pub registration_id: [u8; 16],
    /// The device that registers (required).
    #[serde(with = "serde_hex16")]
    pub device_id: [u8; 16],
    /// A name for the device, at most 64 characters.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "device_name::deserialize"
    )]
    pub device_name: Option<String>,
    /// The OPAQUE registration record (192 bytes).
    #[serde(with = "serde_reg_record")]
    pub record: Vec<u8>,
    /// The key-stretching profile the client used.
    pub ksf_profile: u32,
    /// Whether the account has a secret key.
    pub sk_bit: bool,
    /// The two unlock methods: password and recovery.
    pub wraps: Vec<WrapJson>,
    /// The manifest, as the first row of the vault.
    pub manifest: SealedRowJson,
    /// The first checkpoint.
    pub checkpoint: CheckpointJson,
    /// The public key that checks the password proofs.
    #[serde(with = "serde_b32")]
    pub pk_a: [u8; 32],
    /// The public key that checks the recovery proofs.
    #[serde(with = "serde_b32")]
    pub pk_r: [u8; 32],
}

/// The `201` answer to [`RegisterFinishReq`]; the session cookies come with it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterFinishRes {
    /// The account.
    #[serde(with = "serde_hex16")]
    pub account_id: [u8; 16],
    /// The vault.
    #[serde(with = "serde_hex16")]
    pub vault_id: [u8; 16],
}

/// What a sign-in is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LoginPurposeJson {
    /// A new session (the default).
    Login,
    /// A fresh check of the password inside a session.
    Reauth,
}

/// `POST /api/auth/opaque/login/start`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginStartReq {
    /// The login name.
    pub email: String,
    /// The first OPAQUE message (96 bytes).
    #[serde(with = "serde_ke1")]
    pub ke1: Vec<u8>,
    /// What the sign-in is for; `login` when left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<LoginPurposeJson>,
}

/// The answer to [`LoginStartReq`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginStartRes {
    /// Names this sign-in in `login/finish`.
    #[serde(with = "serde_hex16")]
    pub login_id: [u8; 16],
    /// The second OPAQUE message (320 bytes).
    #[serde(with = "serde_ke2")]
    pub ke2: Vec<u8>,
    /// The key-stretching profile the client must use.
    pub ksf_profile: u8,
    /// Whether the account has a secret key.
    pub sk_hint: bool,
}

/// `POST /api/auth/opaque/login/finish`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginFinishReq {
    /// From [`LoginStartRes`].
    #[serde(with = "serde_hex16")]
    pub login_id: [u8; 16],
    /// The third OPAQUE message (64 bytes).
    #[serde(with = "serde_ke3")]
    pub ke3: Vec<u8>,
    /// The device that signs in (required).
    #[serde(with = "serde_hex16")]
    pub device_id: [u8; 16],
    /// A name for the device, at most 64 characters.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "device_name::deserialize"
    )]
    pub device_name: Option<String>,
    /// What the sign-in is for; `login` when left out. The same value as in
    /// [`LoginStartReq`]; the server refuses a state made for the other one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<LoginPurposeJson>,
}

/// The answer to [`LoginFinishReq`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginFinishRes {
    /// The account.
    #[serde(with = "serde_hex16")]
    pub account_id: [u8; 16],
    /// The vault.
    #[serde(with = "serde_hex16")]
    pub vault_id: [u8; 16],
    /// The epoch of the vault key.
    #[serde(deserialize_with = "u53::deserialize")]
    pub vk_epoch: u64,
}

/// What a hand-over to the admin origin is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HandoffPurposeJson {
    /// A new admin session.
    Login,
    /// A fresh password check, used up on the admin origin.
    Reauth,
}

/// `POST /api/auth/handoff`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandoffReq {
    /// What the hand-over is for.
    pub purpose: HandoffPurposeJson,
    /// Where to go on the admin origin; the server cleans it. 1 to 512
    /// characters.
    #[serde(deserialize_with = "next_path::deserialize")]
    pub next: String,
    /// `SHA-256` of the verifier the admin origin holds.
    #[serde(with = "serde_b32")]
    pub challenge: [u8; 32],
}

/// The answer to [`HandoffReq`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandoffRes {
    /// The code: base64url of 32 bytes, 43 characters.
    pub code: String,
    /// Seconds until the code expires.
    #[serde(deserialize_with = "u53::deserialize")]
    pub expires_in: u64,
}

/// `POST /api/auth/handoff/redeem`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandoffRedeemReq {
    /// The code from [`HandoffRes`].
    pub code: String,
}

/// The answer to [`HandoffRedeemReq`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandoffRedeemRes {
    /// Where to go on the admin origin.
    pub next: String,
}

/// Reads a hand-over code: exactly 43 characters of strict base64url that
/// decode to 32 bytes. The caller answers every failure alike.
pub fn parse_handoff_code(code: &str) -> Result<[u8; HANDOFF_CODE_BYTES], WireError> {
    if code.len() != HANDOFF_CODE_CHARS {
        return Err(WireError::Length {
            expected: HANDOFF_CODE_CHARS,
            got: code.len(),
        });
    }
    fixed::<HANDOFF_CODE_BYTES>(code)
}

/// `GET /api/auth/session`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionRes {
    /// The account, when the session belongs to one.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_hex16_opt"
    )]
    pub account_id: Option<[u8; 16]>,
    /// The login name.
    pub email: String,
    /// The scope of the session: one of [`SESSION_SCOPES`].
    #[serde(deserialize_with = "session_scope::deserialize")]
    pub scope: String,
    /// The origin the session belongs to.
    pub origin: OriginJson,
    /// Unix seconds until which the last fresh re-authentication counts (five
    /// minutes after it). Left out when the session has none, or it ran out.
    ///
    /// Spec: Fase 1 § 4.6 a.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "u53_opt::deserialize"
    )]
    pub reauth_until: Option<u64>,
    /// Whether the user is an active administrator, so the web vault knows to
    /// offer the way to the admin pages. Only the vault origin's answer says it
    /// (`true` or left out, like the other optional booleans, and left out in
    /// the admin origin's answer and for a session that is not `full`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin: Option<bool>,
}

/// The origin a session belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OriginJson {
    /// The vault origin.
    Vault,
    /// The admin origin.
    Admin,
}

/// `GET /api/vault/unlock-methods`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MethodsRes {
    /// The unlock methods.
    pub methods: Vec<WrapJson>,
    /// The public key that checks the password proofs.
    #[serde(with = "serde_b32")]
    pub pk_a: [u8; 32],
    /// The epoch of the vault key.
    #[serde(deserialize_with = "u53::deserialize")]
    pub vk_epoch: u64,
    /// The manifest row.
    pub manifest: SealedRowJson,
}

/// One row in `/changes`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeJson {
    /// The item.
    #[serde(with = "serde_hex16")]
    pub id: [u8; 16],
    /// The revision.
    #[serde(deserialize_with = "u53::deserialize")]
    pub rev: u64,
    /// The sequence number of the change.
    #[serde(deserialize_with = "u53::deserialize")]
    pub seq: u64,
    /// Whether the row is a tombstone.
    pub deleted: bool,
    /// The envelope, for a live row.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_b64_opt"
    )]
    pub blob: Option<Vec<u8>>,
    /// The tag, for a live row.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_b32_opt"
    )]
    pub tag: Option<[u8; 32]>,
    /// The tombstone (40 bytes), for a deleted row.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_tomb_opt"
    )]
    pub tomb: Option<Vec<u8>>,
}

/// `GET /api/sync/changes`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangesRes {
    /// The rows after `since`, oldest first.
    pub changes: Vec<ChangeJson>,
    /// The newest sequence number of the vault.
    #[serde(deserialize_with = "u53::deserialize")]
    pub latest_seq: u64,
    /// The epoch of the vault key.
    #[serde(deserialize_with = "u53::deserialize")]
    pub vk_epoch: u64,
    /// Changes when the vault is restored.
    #[serde(deserialize_with = "u53::deserialize")]
    pub restore_epoch: u64,
    /// The `seq` of the vault when it was last restored; 0 if it never was.
    /// Read in the same transaction as the page.
    #[serde(deserialize_with = "u53::deserialize")]
    pub restore_seq: u64,
    /// The head of the newest checkpoint, when there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<CheckpointHeadJson>,
    /// Whether more rows follow.
    pub has_more: bool,
}

/// `PUT /api/sync/items/{id}`: a live row (`blob` and `tag`) or a tombstone
/// (`deleted: true` and `tomb`), never both. Call [`PutItemReq::validate`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutItemReq {
    /// The revision the client built on; 0 for a new item.
    #[serde(deserialize_with = "u53::deserialize")]
    pub base_rev: u64,
    /// The envelope, for a live row.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_b64_opt"
    )]
    pub blob: Option<Vec<u8>>,
    /// The tag, for a live row.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_b32_opt"
    )]
    pub tag: Option<[u8; 32]>,
    /// `true` for a tombstone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted: Option<bool>,
    /// The tombstone (40 bytes), for a deleted row.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_tomb_opt"
    )]
    pub tomb: Option<Vec<u8>>,
    /// Makes a retry of this request safe.
    #[serde(with = "serde_hex16")]
    pub idem: [u8; 16],
    /// `true` asks to bring a deleted item back; only a live row may ask
    /// ([`PutItemReq::validate`] refuses `true` on a tombstone with
    /// `bad_request`). Absent and `false` are the same.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resurrect: Option<bool>,
    /// The `restore_epoch` the client last saw. When it is not the epoch of the
    /// vault the write is refused with `409 restore_epoch_changed`. Absent
    /// means no condition (clients from before this field work as they did).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "u53_opt::deserialize"
    )]
    pub restore_epoch: Option<u64>,
}

/// The one form a [`PutItemReq`] has.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PutItemForm<'a> {
    /// A live row.
    Live {
        /// The envelope.
        blob: &'a [u8],
        /// The tag.
        tag: &'a [u8; 32],
    },
    /// A tombstone.
    Deleted {
        /// The tombstone.
        tomb: &'a [u8],
    },
}

impl fmt::Debug for PutItemForm<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PutItemForm::Live { .. } => "PutItemForm::Live([redacted])",
            PutItemForm::Deleted { .. } => "PutItemForm::Deleted([redacted])",
        })
    }
}

impl PutItemReq {
    /// Checks that the request has exactly one form: `blob` and `tag` (and
    /// neither `tomb` nor `deleted: true`), or `deleted: true` and `tomb` (and
    /// neither `blob` nor `tag`), and that only the live form asks to bring an
    /// item back (`resurrect: true`): a tombstone that asks to be brought back
    /// means nothing. `resurrect: false` is allowed on either form. The size of
    /// the tombstone is already checked by parsing; the envelope is the
    /// caller's to check. Every failure is answered with `bad_request`.
    ///
    /// Spec: Fase 1 § 8.4 ("No resurrection without an active choice").
    pub fn validate(&self) -> Result<PutItemForm<'_>, WireError> {
        match (&self.blob, &self.tag, self.deleted, &self.tomb) {
            (Some(blob), Some(tag), None | Some(false), None) => {
                Ok(PutItemForm::Live { blob, tag })
            }
            (None, None, Some(true), Some(tomb)) => {
                if self.resurrect == Some(true) {
                    return Err(WireError::Field("resurrect"));
                }
                Ok(PutItemForm::Deleted { tomb })
            }
            _ => Err(WireError::Field("blob, tag, deleted, tomb")),
        }
    }

    /// Whether the request asks to bring a deleted item back (`resurrect:
    /// true`). Absent and `false` are `false`. Read it after
    /// [`PutItemReq::validate`]: only a live row can ask.
    pub fn resurrect_requested(&self) -> bool {
        self.resurrect == Some(true)
    }
}

/// The answer to a stored [`PutItemReq`].
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutItemRes {
    /// The new revision.
    #[serde(deserialize_with = "u53::deserialize")]
    pub rev: u64,
    /// The sequence number of the change.
    #[serde(deserialize_with = "u53::deserialize")]
    pub seq: u64,
    /// Whether this answer repeats an earlier one for the same `idem`.
    pub replayed: bool,
}

/// The `409` answer: the row as it is now.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConflictRes {
    /// The revision on the server.
    #[serde(deserialize_with = "u53::deserialize")]
    pub current_rev: u64,
    /// The envelope, when the row is live.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_b64_opt"
    )]
    pub blob: Option<Vec<u8>>,
    /// The tag, when the row is live.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_b32_opt"
    )]
    pub tag: Option<[u8; 32]>,
    /// Whether the row is a tombstone.
    pub deleted: bool,
}

/// Whether the row that a conflict answer describes is one of the three
/// things a server can hold: a row that is not there (`current_rev` 0, not
/// deleted, no blob and no tag: the answer to a write against a row that does
/// not exist), a live row (a `current_rev` of at least 1 with its blob and
/// tag), or a tombstone (a `current_rev` of at least 1, no blob and no tag:
/// a row that was written has a revision, so a deleted one at 0 is no row).
fn conflict_row_is_valid(current_rev: u64, deleted: bool, has_blob: bool, has_tag: bool) -> bool {
    match (deleted, current_rev) {
        (true, 0) => false,
        (true, _) => !has_blob && !has_tag,
        (false, 0) => !has_blob && !has_tag,
        (false, _) => has_blob && has_tag,
    }
}

impl ConflictRes {
    /// Checks the row of the answer (see [`conflict_row_is_valid`]): a live
    /// row has its blob and tag, a tombstone (`current_rev` of at least 1) and
    /// a row that is not there (`current_rev` 0, not deleted) have neither.
    /// Every failure is `bad_request`.
    pub fn validate(&self) -> Result<(), WireError> {
        if conflict_row_is_valid(
            self.current_rev,
            self.deleted,
            self.blob.is_some(),
            self.tag.is_some(),
        ) {
            Ok(())
        } else {
            Err(WireError::Field("current_rev, blob, tag, deleted"))
        }
    }
}

/// One operation of a batch: the same as a [`PutItemReq`], with the id of the
/// item in the body instead of in the path. A live row (`blob` and `tag`) or a
/// tombstone (`deleted: true` and `tomb`), never both. Call
/// [`BatchOpJson::validate`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchOpJson {
    /// The item.
    #[serde(with = "serde_hex16")]
    pub id: [u8; 16],
    /// The revision the client built on; 0 for a new item.
    #[serde(deserialize_with = "u53::deserialize")]
    pub base_rev: u64,
    /// The envelope, for a live row.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_b64_opt"
    )]
    pub blob: Option<Vec<u8>>,
    /// The tag, for a live row.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_b32_opt"
    )]
    pub tag: Option<[u8; 32]>,
    /// `true` for a tombstone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted: Option<bool>,
    /// The tombstone (40 bytes), for a deleted row.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_tomb_opt"
    )]
    pub tomb: Option<Vec<u8>>,
    /// Makes a retry of this operation safe.
    #[serde(with = "serde_hex16")]
    pub idem: [u8; 16],
    /// `true` asks to bring a deleted item back; only a live row may ask.
    /// Absent and `false` are the same.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resurrect: Option<bool>,
    /// The `restore_epoch` the client last saw, as in [`PutItemReq`]. A
    /// different one gives this operation `409 restore_epoch_changed` in its
    /// own place; the other operations are not affected.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "u53_opt::deserialize"
    )]
    pub restore_epoch: Option<u64>,
}

/// The one form a [`BatchOpJson`] has.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BatchOpForm<'a> {
    /// A live row.
    Live {
        /// The envelope.
        blob: &'a [u8],
        /// The tag.
        tag: &'a [u8; 32],
        /// Whether the row asks to bring a deleted item back.
        resurrect: bool,
    },
    /// A tombstone.
    Deleted {
        /// The tombstone.
        tomb: &'a [u8],
    },
}

impl fmt::Debug for BatchOpForm<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            BatchOpForm::Live { .. } => "BatchOpForm::Live([redacted])",
            BatchOpForm::Deleted { .. } => "BatchOpForm::Deleted([redacted])",
        })
    }
}

impl BatchOpJson {
    /// Checks that the operation has exactly one form: `blob` and `tag` (and
    /// neither `tomb` nor `deleted: true`), or `deleted: true` and `tomb` (and
    /// neither `blob` nor `tag`), and that only the live form asks to bring an
    /// item back (`resurrect: true`). The size of the tombstone is already
    /// checked by parsing; the envelope is the caller's to check. Every
    /// failure is answered with `bad_request`.
    pub fn validate(&self) -> Result<BatchOpForm<'_>, WireError> {
        match (&self.blob, &self.tag, self.deleted, &self.tomb) {
            (Some(blob), Some(tag), None | Some(false), None) => Ok(BatchOpForm::Live {
                blob,
                tag,
                resurrect: self.resurrect == Some(true),
            }),
            (None, None, Some(true), Some(tomb)) => {
                if self.resurrect == Some(true) {
                    return Err(WireError::Field("resurrect"));
                }
                Ok(BatchOpForm::Deleted { tomb })
            }
            _ => Err(WireError::Field("blob, tag, deleted, tomb")),
        }
    }
}

/// `POST /api/sync/batch`: 1 to [`MAX_BATCH_OPS`] operations, processed in
/// order. Call [`BatchReq::validate`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchReq {
    /// The operations.
    pub ops: Vec<BatchOpJson>,
    /// The import window the operations are counted against, from
    /// `POST /api/sync/import` ([`ImportWindowRes`]). Left out for a batch that
    /// is not an import: that is the shape of the second milestone.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_hex16_opt"
    )]
    pub import_window: Option<[u8; 16]>,
}

impl BatchReq {
    /// Checks the number of operations: at least one and at most
    /// [`MAX_BATCH_OPS`]. The form of each operation is checked by
    /// [`BatchOpJson::validate`], one at a time, because a bad operation is
    /// answered in its own place and does not stop the others.
    pub fn validate(&self) -> Result<(), WireError> {
        if self.ops.is_empty() || self.ops.len() > MAX_BATCH_OPS {
            return Err(WireError::Field("ops"));
        }
        Ok(())
    }
}

/// The result of one operation of a batch. It has exactly one form, and a
/// field that does not belong to the form is left out (never `null`):
///
/// * stored: `status` 200 with `rev`, `seq` and `replayed`;
/// * conflict: `status` 409 with `current_rev` and `deleted`, and `blob` and
///   `tag` when the row is live (`current_rev` of at least 1, not deleted); a
///   deleted row (`current_rev` of at least 1), and a row that is not there
///   (`current_rev` 0, not deleted), have neither;
/// * refused: a `status` from 400 to 599 with the `error` code;
/// * restore epoch changed: `status` 409 with `error` `restore_epoch_changed`
///   and the vault's `restore_epoch` now (the operation named another one).
///
/// Call [`BatchResultJson::validate`] on a result that comes from outside.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchResultJson {
    /// The HTTP status the same operation would have had as a single write.
    pub status: u16,
    /// The new revision (stored).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "u53_opt::deserialize"
    )]
    pub rev: Option<u64>,
    /// The sequence number of the change (stored).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "u53_opt::deserialize"
    )]
    pub seq: Option<u64>,
    /// Whether this result repeats an earlier one for the same `idem`
    /// (stored).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replayed: Option<bool>,
    /// The revision on the server (conflict).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "u53_opt::deserialize"
    )]
    pub current_rev: Option<u64>,
    /// The envelope, when the row on the server is live (conflict).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_b64_opt"
    )]
    pub blob: Option<Vec<u8>>,
    /// The tag, when the row on the server is live (conflict).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_b32_opt"
    )]
    pub tag: Option<[u8; 32]>,
    /// Whether the row on the server is a tombstone (conflict).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted: Option<bool>,
    /// One of [`ERROR_CODES`] (refused, and `restore_epoch_changed`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The `restore_epoch` of the vault now (`restore_epoch_changed`).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "u53_opt::deserialize"
    )]
    pub restore_epoch: Option<u64>,
}

impl BatchResultJson {
    const BLANK: Self = Self {
        status: 0,
        rev: None,
        seq: None,
        replayed: None,
        current_rev: None,
        blob: None,
        tag: None,
        deleted: None,
        error: None,
        restore_epoch: None,
    };

    /// The result of an operation that named another `restore_epoch` than the
    /// one the vault has (`current`): `409 restore_epoch_changed`.
    pub fn restore_epoch_changed(current: u64) -> Self {
        Self {
            status: 409,
            error: Some(RESTORE_EPOCH_CHANGED.to_owned()),
            restore_epoch: Some(current),
            ..Self::BLANK
        }
    }

    /// The result of a stored operation.
    pub fn stored(rev: u64, seq: u64, replayed: bool) -> Self {
        Self {
            status: 200,
            rev: Some(rev),
            seq: Some(seq),
            replayed: Some(replayed),
            ..Self::BLANK
        }
    }

    /// The result of an operation that met another row on the server.
    pub fn conflict(c: ConflictRes) -> Self {
        Self {
            status: 409,
            current_rev: Some(c.current_rev),
            blob: c.blob,
            tag: c.tag,
            deleted: Some(c.deleted),
            ..Self::BLANK
        }
    }

    /// The result of an operation the server refused with `code`: the status
    /// is the one of the code (see [`crate::error::status_of`]). The code must
    /// be one of [`ERROR_CODES`] and not have the status 409, which always
    /// means a conflict (a debug build panics otherwise); a stale
    /// `restore_epoch` has its own constructor,
    /// [`BatchResultJson::restore_epoch_changed`].
    pub fn refused(code: &'static str) -> Self {
        let result = Self {
            status: crate::error::status_of(code).as_u16(),
            error: Some(code.to_owned()),
            ..Self::BLANK
        };
        debug_assert!(result.validate().is_ok(), "{code:?} cannot be a refusal");
        result
    }

    /// Checks that the result has exactly one form (see the type) with the
    /// status that goes with it: 200 for stored, 409 for a conflict, and for a
    /// refusal the status of its code. Every failure is `bad_request`.
    pub fn validate(&self) -> Result<(), WireError> {
        let has_stored = self.rev.is_some() || self.seq.is_some() || self.replayed.is_some();
        let has_conflict = self.current_rev.is_some()
            || self.deleted.is_some()
            || self.blob.is_some()
            || self.tag.is_some();
        let has_epoch = self.restore_epoch.is_some();
        let ok = match (has_stored, has_conflict, self.error.as_deref()) {
            // Restore epoch changed: 409, the code and the epoch now, and no
            // field of another form.
            (false, false, Some(RESTORE_EPOCH_CHANGED)) => has_epoch && self.status == 409,
            // Every other form has no `restore_epoch`.
            _ if has_epoch => false,
            // Stored: all three fields (a revision starts at 1), and 200.
            (true, false, None) => {
                self.rev.is_some_and(|rev| rev >= 1)
                    && self.seq.is_some()
                    && self.replayed.is_some()
                    && self.status == 200
            }
            // Conflict: 409, and the row of the server is live (blob and tag),
            // deleted, or not there at all (`current_rev` 0): neither blob
            // nor tag for the last two.
            (false, true, None) => match (self.current_rev, self.deleted) {
                (Some(current_rev), Some(deleted)) => {
                    self.status == 409
                        && conflict_row_is_valid(
                            current_rev,
                            deleted,
                            self.blob.is_some(),
                            self.tag.is_some(),
                        )
                }
                _ => false,
            },
            // Refused: one of the codes, with the status of that code. 409 is
            // the conflict form, so a code with that status is never a refusal.
            (false, false, Some(code)) => {
                ERROR_CODES.contains(&code)
                    && self.status != 409
                    && self.status == crate::error::status_of(code).as_u16()
            }
            _ => false,
        };
        if ok {
            Ok(())
        } else {
            Err(WireError::Field("status, rev, seq, current_rev, error"))
        }
    }
}

/// The `200` answer to [`BatchReq`]: one result for each operation, in the
/// order of the request.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchRes {
    /// The results.
    pub results: Vec<BatchResultJson>,
}

impl BatchRes {
    /// Checks the number of results (1 to [`MAX_BATCH_OPS`], one for each
    /// operation of the request) and that each result is valid. Every
    /// failure is `bad_request`.
    pub fn validate(&self) -> Result<(), WireError> {
        if self.results.is_empty() || self.results.len() > MAX_BATCH_OPS {
            return Err(WireError::Field("results"));
        }
        self.results.iter().try_for_each(BatchResultJson::validate)
    }
}

/// The `200` answer to `PUT /api/sync/checkpoint`.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointPutRes {
    /// The sequence number of the checkpoint now stored.
    #[serde(deserialize_with = "u53::deserialize")]
    pub seq: u64,
}

/// The `409` answer to `PUT /api/sync/checkpoint` when the stored checkpoint
/// is newer (or the same `seq` with other bytes).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointStaleRes {
    /// Always `checkpoint_stale`.
    #[serde(deserialize_with = "stale_code::deserialize")]
    pub error: String,
    /// The sequence number of the checkpoint that is stored.
    #[serde(deserialize_with = "u53::deserialize")]
    pub stored_seq: u64,
}

impl CheckpointStaleRes {
    /// The answer for a stored checkpoint at `stored_seq`.
    pub fn new(stored_seq: u64) -> Self {
        Self {
            error: "checkpoint_stale".to_owned(),
            stored_seq,
        }
    }
}

/// `PUT /api/sync/checkpoint`: a checkpoint ([`CheckpointJson`]) and an optional
/// condition on the `restore_epoch` of the vault.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointPutReq {
    /// The sequence number the checkpoint covers.
    #[serde(deserialize_with = "u53::deserialize")]
    pub seq: u64,
    /// The digest of `entries`.
    #[serde(with = "serde_b32")]
    pub digest: [u8; 32],
    /// The MAC over the checkpoint.
    #[serde(with = "serde_b32")]
    pub mac: [u8; 32],
    /// The entries: 56 bytes for each row.
    #[serde(with = "serde_b64")]
    pub entries: Vec<u8>,
    /// The `restore_epoch` the client last saw. When it is not the epoch of the
    /// vault the upload is refused with `409 restore_epoch_changed`, before
    /// anything about `seq` is looked at. Absent means no condition.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "u53_opt::deserialize"
    )]
    pub restore_epoch: Option<u64>,
}

/// The `409` answer to a write that names another `restore_epoch` than the one
/// the vault has: the code and the epoch the vault has now.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreEpochChangedRes {
    /// Always `restore_epoch_changed`.
    #[serde(deserialize_with = "epoch_changed_code::deserialize")]
    pub error: String,
    /// The `restore_epoch` of the vault now.
    #[serde(deserialize_with = "u53::deserialize")]
    pub restore_epoch: u64,
}

impl RestoreEpochChangedRes {
    /// The answer for a vault at `restore_epoch`.
    pub fn new(restore_epoch: u64) -> Self {
        Self {
            error: RESTORE_EPOCH_CHANGED.to_owned(),
            restore_epoch,
        }
    }
}

/// One row of the frozen list in `GET /api/sync/restore-rows`: what the vault
/// held for an item at the last restore bump.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreRowJson {
    /// The item.
    #[serde(with = "serde_hex16")]
    pub id: [u8; 16],
    /// Its revision at the bump.
    #[serde(deserialize_with = "u53::deserialize")]
    pub rev: u64,
    /// Its sequence number at the bump.
    #[serde(deserialize_with = "u53::deserialize")]
    pub seq: u64,
    /// The SHA-256 of its envelope; left out for a tombstone.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_b32_opt"
    )]
    pub hash: Option<[u8; 32]>,
}

/// `GET /api/sync/restore-rows`: one page of the list the server froze at the
/// last restore bump, in item id order. A vault that was never restored has
/// `restore_seq` 0 and no rows. The list has no MAC.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreRowsRes {
    /// Changes when the vault is restored.
    #[serde(deserialize_with = "u53::deserialize")]
    pub restore_epoch: u64,
    /// The `seq` of the vault at the last restore bump; 0 if it never was.
    #[serde(deserialize_with = "u53::deserialize")]
    pub restore_seq: u64,
    /// The rows of the page.
    pub rows: Vec<RestoreRowJson>,
    /// Where the next page starts: the id of the last row of this page. Left
    /// out on the last page.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_hex16_opt"
    )]
    pub next_after: Option<[u8; 16]>,
    /// Whether more rows follow.
    pub has_more: bool,
}

impl RestoreRowsRes {
    /// Checks that `next_after` is there exactly when `has_more` is true, as
    /// for the listing. Every failure is `bad_request`.
    pub fn validate(&self) -> Result<(), WireError> {
        if self.next_after.is_some() != self.has_more {
            return Err(WireError::Field("next_after, has_more"));
        }
        Ok(())
    }
}

/// `GET /api/sync/items`: one page of the full listing, in item id order,
/// tombstones and the manifest included.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemsRes {
    /// The rows of the page.
    pub items: Vec<ChangeJson>,
    /// The sequence number of the vault when the page was read.
    #[serde(deserialize_with = "u53::deserialize")]
    pub as_of_seq: u64,
    /// The epoch of the vault key.
    #[serde(deserialize_with = "u53::deserialize")]
    pub vk_epoch: u64,
    /// Changes when the vault is restored.
    #[serde(deserialize_with = "u53::deserialize")]
    pub restore_epoch: u64,
    /// The `seq` of the vault when it was last restored; 0 if it never was.
    /// Read in the same transaction as the page.
    #[serde(deserialize_with = "u53::deserialize")]
    pub restore_seq: u64,
    /// Where the next page starts: the id of the last row of this page. Left
    /// out on the last page.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_hex16_opt"
    )]
    pub next_after: Option<[u8; 16]>,
    /// Whether more rows follow.
    pub has_more: bool,
}

impl ItemsRes {
    /// Checks that `next_after` is there exactly when `has_more` is true: a
    /// page with more behind it says where to go on, and the last page does
    /// not. Every failure is `bad_request`.
    pub fn validate(&self) -> Result<(), WireError> {
        if self.next_after.is_some() != self.has_more {
            return Err(WireError::Field("next_after, has_more"));
        }
        Ok(())
    }
}

/// The data of an event on `GET /api/sync/events` (`hello` and `sync`): the
/// sequence number of the vault and nothing else.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncEventJson {
    /// The sequence number of the vault.
    #[serde(deserialize_with = "u53::deserialize")]
    pub seq: u64,
}

/// The `200` answer to `POST /api/auth/challenge`: a nonce that can be used
/// once, bound to the session, and the seconds it lives.
///
/// Spec: Fase 1 § 4.6 (`{nonce (32 bytes), expires_in: 300}`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengeRes {
    /// The nonce (32 bytes); it goes back in `Ferret-Nonce`.
    #[serde(with = "serde_b32")]
    pub nonce: [u8; 32],
    /// Seconds until the nonce expires.
    pub expires_in: u32,
}

/// `POST /api/auth/opaque/reregister/start`: the first step of a new OPAQUE
/// registration inside a session (a password change, or a recovery).
///
/// Spec: Fase 1 § 4.3 (changing MP) and § 6.3 step 1.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReregisterStartReq {
    /// The OPAQUE registration request (32 bytes).
    #[serde(with = "serde_reg_request_b32")]
    pub registration_request: [u8; 32],
}

/// The answer to [`ReregisterStartReq`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReregisterStartRes {
    /// The OPAQUE registration response (64 bytes).
    #[serde(with = "serde_reg_response")]
    pub registration_response: Vec<u8>,
}

/// `PUT /api/vault/unlock-methods/password`: a new password (a new OPAQUE
/// record, a new wrap and a new manifest). A sensitive operation: the body
/// comes with `Ferret-Nonce` and `Ferret-Proof` (at most [`MAX_SIGNED_BODY`]
/// bytes), and `kek_generation` is higher than the stored one.
///
/// Spec: Fase 1 § 4.6 (the endpoint table), § 4.3 (changing MP; the wrap is
/// [`PASSWORD_WRAP_LEN`] bytes).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordPutReq {
    /// The OPAQUE registration record (192 bytes).
    #[serde(with = "serde_reg_record")]
    pub registration_record: Vec<u8>,
    /// The key-stretching profile the client used.
    pub ksf_profile: u8,
    /// The wrap of the vault key under the new password (104 bytes).
    #[serde(with = "serde_password_wrap")]
    pub wrap: Vec<u8>,
    /// The generation of the new key-encryption key.
    pub kek_generation: u32,
    /// The manifest as the next revision of the manifest row.
    pub manifest: SealedRowJson,
}

/// The `200` answer to [`PasswordPutReq`].
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordPutRes {
    /// The generation now stored.
    pub kek_generation: u32,
    /// The sequence number of the vault after the manifest was written.
    #[serde(deserialize_with = "u53::deserialize")]
    pub seq: u64,
}

/// The `200` answer to [`RecoveryPutReq`]: the same two numbers as
/// [`PasswordPutRes`].
pub type RecoveryPutRes = PasswordPutRes;

/// `PUT /api/vault/unlock-methods/recovery`: a new recovery key (a new wrap, a
/// new public key and a new manifest). A sensitive operation, signed like
/// [`PasswordPutReq`].
///
/// Spec: Fase 1 § 4.6 (the endpoint table; the wrap is [`RECOVERY_WRAP_LEN`]
/// bytes, and a wrap of a password has more).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryPutReq {
    /// The wrap of the vault key under the new recovery key (72 bytes).
    #[serde(with = "serde_recovery_wrap")]
    pub wrap: Vec<u8>,
    /// The generation of the new key-encryption key.
    pub kek_generation: u32,
    /// The public key that checks the recovery proofs.
    #[serde(with = "serde_b32")]
    pub pk_r: [u8; 32],
    /// The manifest as the next revision of the manifest row.
    pub manifest: SealedRowJson,
}

/// The `200` answer to `GET /api/vault/recovery`: what a client needs to open
/// the vault with the recovery key. Call [`RecoveryRes::validate`].
///
/// Spec: Fase 1 § 6.3 step 2.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryRes {
    /// The account.
    #[serde(with = "serde_hex16")]
    pub account_id: [u8; 16],
    /// The vault.
    #[serde(with = "serde_hex16")]
    pub vault_id: [u8; 16],
    /// The epoch of the vault key.
    #[serde(deserialize_with = "u53::deserialize")]
    pub vk_epoch: u64,
    /// The key-stretching profile of the account.
    pub ksf_profile: u8,
    /// The recovery wrap.
    pub wrap: WrapJson,
    /// The manifest row.
    pub manifest: SealedRowJson,
}

impl RecoveryRes {
    /// Checks that the wrap is the recovery method (type 2), has the size of a
    /// recovery wrap and carries no passkey fields. Every failure is
    /// `bad_request`.
    ///
    /// Spec: Fase 1 § 4.3 (a recovery wrap is 72 bytes; `credential_id` and
    /// `prf_salt` belong to a passkey).
    pub fn validate(&self) -> Result<(), WireError> {
        if self.wrap.method_type != 2
            || self.wrap.wrap.len() != RECOVERY_WRAP_LEN
            || self.wrap.credential_id.is_some()
            || self.wrap.prf_salt.is_some()
        {
            return Err(WireError::Field("wrap"));
        }
        Ok(())
    }
}

/// `POST /api/vault/recover`: a new password and a new recovery key, signed
/// with the recovery key (`sk_r`). The body is at most [`MAX_SIGNED_BODY`]
/// bytes, and every field is needed.
///
/// Spec: Fase 1 § 6.3 step 4 (`{ registration_record, ksf_profile, pw_wrap,
/// rk_wrap, pk_r_new, manifest }`), with the two generations of the new wraps
/// added: the wrap AAD binds `kek_generation` (§ 4.3), the client picks it
/// (the manifest is sealed and the floor lives on the device), and the server
/// can neither derive it nor check that it is higher than the stored one
/// without it.
///
/// The new recovery wrap is made under the `method_id` of the stored recovery
/// method, which the server keeps (the AAD binds the id too).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoverReq {
    /// The OPAQUE registration record of the new password (192 bytes).
    #[serde(with = "serde_reg_record")]
    pub registration_record: Vec<u8>,
    /// The key-stretching profile the client used.
    pub ksf_profile: u8,
    /// The wrap of the vault key under the new password (104 bytes).
    #[serde(with = "serde_password_wrap")]
    pub pw_wrap: Vec<u8>,
    /// The wrap of the vault key under the new recovery key (72 bytes).
    #[serde(with = "serde_recovery_wrap")]
    pub rk_wrap: Vec<u8>,
    /// The generation of the key-encryption key of `pw_wrap`.
    pub pw_kek_generation: u32,
    /// The generation of the key-encryption key of `rk_wrap`.
    pub rk_kek_generation: u32,
    /// The public key that checks the proofs of the new recovery key.
    #[serde(with = "serde_b32")]
    pub pk_r_new: [u8; 32],
    /// The manifest as the next revision of the manifest row.
    pub manifest: SealedRowJson,
}

/// The `200` answer to [`RecoverReq`].
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoverRes {
    /// Whether the session that made the call ended with it (a reset session
    /// does; a full session does not).
    pub session_ended: bool,
    /// The sequence number of the vault after the manifest was written.
    #[serde(deserialize_with = "u53::deserialize")]
    pub seq: u64,
}

/// `POST /api/auth/redeem`: a sign-in code from the administrator, with the
/// e-mail it was made for. Its `Debug` shows neither. Any text reads: the
/// redeem route checks length and form, and every failure is the same `401`.
///
/// Spec: Fase 1 § 6.3 step 1.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedeemReq {
    /// The login name.
    pub email: String,
    /// The code.
    pub code: String,
}

/// The `200` answer to [`RedeemReq`]; the session cookies come with it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedeemRes {
    /// Always [`REDEEM_SCOPE`]: the session may do the things of § 6.3 step 1
    /// and nothing else.
    #[serde(deserialize_with = "redeem_scope::deserialize")]
    pub scope: String,
}

/// `POST /api/sync/import`: asks for an import window for `ops` operations.
/// Needs a fresh re-authentication. Any `ops` reads; the import route refuses
/// 0 and too many (`quota_exceeded`).
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportWindowReq {
    /// How many operations the import will send.
    pub ops: u32,
}

/// The `200` answer to [`ImportWindowReq`]; `window_id` goes in the
/// `import_window` of each [`BatchReq`] of the import.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportWindowRes {
    /// Names the window.
    #[serde(with = "serde_hex16")]
    pub window_id: [u8; 16],
    /// How many operations the window holds.
    pub ops: u32,
    /// Seconds until the window ends.
    pub expires_in: u32,
}

/// The platform of a device, as the device says it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PlatformJson {
    /// Windows.
    Windows,
    /// macOS.
    Macos,
    /// Linux.
    Linux,
    /// Android.
    Android,
    /// iOS and iPadOS.
    Ios,
    /// ChromeOS.
    Chromeos,
    /// Anything else.
    Other,
}

impl PlatformJson {
    /// Every platform, in the order of [`PLATFORMS`].
    pub const ALL: [PlatformJson; 7] = [
        PlatformJson::Windows,
        PlatformJson::Macos,
        PlatformJson::Linux,
        PlatformJson::Android,
        PlatformJson::Ios,
        PlatformJson::Chromeos,
        PlatformJson::Other,
    ];

    /// The word on the wire, which is also the word in the `platform` column
    /// of `ferret_devices`.
    pub const fn as_str(self) -> &'static str {
        match self {
            PlatformJson::Windows => "windows",
            PlatformJson::Macos => "macos",
            PlatformJson::Linux => "linux",
            PlatformJson::Android => "android",
            PlatformJson::Ios => "ios",
            PlatformJson::Chromeos => "chromeos",
            PlatformJson::Other => "other",
        }
    }

    /// The platform of a word, or `None` for a word that is not one.
    pub fn from_word(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.as_str() == word)
    }
}

/// The kind of client in a device sign-in: always `device`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceClientJson {
    /// A device client, which signs in for tokens instead of a session cookie.
    Device,
}

/// The `token_type` of a device's tokens: always `DPoP`, never a free text.
///
/// RFC 9449 § 5 (`token_type` `DPoP`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TokenTypeJson {
    /// Tokens bound to the device key with DPoP proofs.
    #[serde(rename = "DPoP")]
    DPoP,
}

/// A device token on the wire: exactly [`TOKEN_CHARS`] characters of strict
/// base64url without padding that decode to 32 bytes. Anything else is
/// refused when it is read (`bad_request`). The text is a secret: its `Debug`
/// shows nothing, and it is zeroed when dropped. It has no `Clone` and no
/// `PartialEq`: the server never copies or compares the text of a token, it
/// reads it with `TokenSecret::from_wire` and compares the hash.
///
/// Spec: Fase 1 § 7.6 (never tokens in URLs or logs).
#[derive(Serialize)]
#[serde(transparent)]
pub struct TokenJson(pub String);

impl TokenJson {
    /// Whether `text` is a token: [`TOKEN_CHARS`] characters of strict
    /// base64url that decode to 32 bytes.
    fn is_valid(text: &str) -> bool {
        text.len() == TOKEN_CHARS
            && b64url::decode(text).is_ok_and(|bytes| zeroize::Zeroizing::new(bytes).len() == 32)
    }
}

impl<'de> Deserialize<'de> for TokenJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let token = TokenJson(String::deserialize(deserializer)?);
        if !TokenJson::is_valid(&token.0) {
            return Err(de::Error::custom(
                "a token is 43 characters of base64url without padding",
            ));
        }
        Ok(token)
    }
}

impl Drop for TokenJson {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

/// `POST /api/auth/opaque/login/finish` from a device client: the OPAQUE
/// finish and what the new device is called. The device gets its id from the
/// server, and its key is the one in the DPoP proof of the request, so the body
/// carries neither; nor a `purpose` (a device does not re-authenticate).
///
/// Spec: Fase 1 § 7.6 (the device registry); RFC 9449 § 5.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceLoginFinishReq {
    /// From [`LoginStartRes`].
    #[serde(with = "serde_hex16")]
    pub login_id: [u8; 16],
    /// The third OPAQUE message (64 bytes).
    #[serde(with = "serde_ke3")]
    pub ke3: Vec<u8>,
    /// Always `device`: the key that tells this body from the cookie one.
    pub client: DeviceClientJson,
    /// A name for the device: 1 to 64 characters.
    #[serde(deserialize_with = "device_name_required::deserialize")]
    pub device_name: String,
    /// The platform of the device.
    pub platform: PlatformJson,
}

/// The body of `POST /api/auth/opaque/login/finish`: the cookie sign-in of the
/// web vault ([`LoginFinishReq`], unchanged) or the sign-in of a device client
/// ([`DeviceLoginFinishReq`]). The body with the key `client` is the device
/// one; every other body is the cookie one.
pub enum LoginFinishBody {
    /// A device client signs in for tokens.
    Device(DeviceLoginFinishReq),
    /// The web vault signs in for a session cookie.
    Cookie(LoginFinishReq),
}

impl LoginFinishBody {
    /// Reads the body. It looks for the key `client` first, without looking at
    /// anything else, and then reads the bytes straight as one of the two
    /// shapes, so each shape is refused with its own field codes
    /// (`malformed_ke3`, see [`refusal_code`]) just as when it is read alone.
    /// Bytes that are not a JSON object are read as the cookie shape, which
    /// refuses them as it always did.
    pub fn from_json(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        /// Only the key `client`; every other field is skipped unread.
        #[derive(Deserialize)]
        struct Probe {
            client: Option<de::IgnoredAny>,
        }
        match serde_json::from_slice::<Probe>(bytes) {
            Ok(Probe { client: Some(_) }) => {
                serde_json::from_slice(bytes).map(LoginFinishBody::Device)
            }
            _ => serde_json::from_slice(bytes).map(LoginFinishBody::Cookie),
        }
    }
}

impl fmt::Debug for LoginFinishBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            LoginFinishBody::Device(_) => "LoginFinishBody::Device([redacted])",
            LoginFinishBody::Cookie(_) => "LoginFinishBody::Cookie([redacted])",
        })
    }
}

/// The `200` answer to [`DeviceLoginFinishReq`]: the account, the id the
/// server gave the device, and its first tokens.
///
/// Spec: Fase 1 § 7.6; RFC 9449 § 5.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceLoginFinishRes {
    /// The account.
    #[serde(with = "serde_hex16")]
    pub account_id: [u8; 16],
    /// The vault.
    #[serde(with = "serde_hex16")]
    pub vault_id: [u8; 16],
    /// The epoch of the vault key.
    #[serde(deserialize_with = "u53::deserialize")]
    pub vk_epoch: u64,
    /// The id the server gave the device.
    #[serde(with = "serde_hex16")]
    pub device_id: [u8; 16],
    /// The access token.
    pub access_token: TokenJson,
    /// The refresh token.
    pub refresh_token: TokenJson,
    /// Always `DPoP`.
    pub token_type: TokenTypeJson,
    /// Seconds until the access token expires ([`ACCESS_TOKEN_SECS`]).
    pub expires_in: u32,
}

/// `POST /api/auth/token/refresh`: a refresh token, with a DPoP proof of the
/// device key in the `DPoP` header.
///
/// Spec: Fase 1 § 7.6 (every renewal needs a proof from the device key).
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenRefreshReq {
    /// The refresh token, used once.
    pub refresh_token: TokenJson,
}

/// The `200` answer to [`TokenRefreshReq`]: a new access token and the next
/// refresh token.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenRes {
    /// The new access token.
    pub access_token: TokenJson,
    /// The next refresh token.
    pub refresh_token: TokenJson,
    /// Always `DPoP`.
    pub token_type: TokenTypeJson,
    /// Seconds until the access token expires ([`ACCESS_TOKEN_SECS`]).
    pub expires_in: u32,
}

/// `POST /api/auth/token/revoke`: a device signs out. The answer is `204`, also
/// for a token the server does not know.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenRevokeReq {
    /// The refresh token of the device.
    pub refresh_token: TokenJson,
}

/// What a row of the list of devices is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceKindJson {
    /// A device client with tokens.
    Device,
    /// A browser with a session of the web vault.
    Web,
}

/// One row of `GET /api/auth/devices`. A device with tokens has a name and its
/// platform; a browser has no platform, and its name is `""` when it never
/// gave one. Call [`DevicesRes::validate`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceJson {
    /// The device.
    #[serde(with = "serde_hex16")]
    pub id: [u8; 16],
    /// A device with tokens, or a browser.
    pub kind: DeviceKindJson,
    /// The name; `""` for a browser that never gave one.
    #[serde(deserialize_with = "device_name_listed::deserialize")]
    pub name: String,
    /// The platform, for a device with tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<PlatformJson>,
    /// When the device first signed in (Unix seconds).
    #[serde(deserialize_with = "u53::deserialize")]
    pub created_at: u64,
    /// When the device was last seen (Unix seconds).
    #[serde(deserialize_with = "u53::deserialize")]
    pub last_seen: u64,
    /// Whether this row is the browser that asks.
    pub current: bool,
}

/// `GET /api/auth/devices`: at most [`MAX_DEVICE_LIST`] rows, checked when the
/// list is read. An account with more rows than that gets the first
/// [`MAX_DEVICE_LIST`] and, in `more`, how many were left out, so the list is
/// cut instead of refused. Call [`DevicesRes::validate`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevicesRes {
    /// The devices.
    #[serde(deserialize_with = "device_list::deserialize")]
    pub devices: Vec<DeviceJson>,
    /// How many rows were left out; left out when none were.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub more: Option<u32>,
}

impl DeviceJson {
    /// Checks the row: a device with tokens has a name and a platform, a
    /// browser has no platform. Every failure is `bad_request`.
    pub fn validate(&self) -> Result<(), WireError> {
        let ok = match self.kind {
            DeviceKindJson::Device => !self.name.is_empty() && self.platform.is_some(),
            DeviceKindJson::Web => self.platform.is_none(),
        };
        if ok {
            Ok(())
        } else {
            Err(WireError::Field("kind, name, platform"))
        }
    }
}

impl DevicesRes {
    /// Checks every row ([`DeviceJson::validate`]), and that `more` is there
    /// only on a full list and is at least 1. Every failure is `bad_request`.
    pub fn validate(&self) -> Result<(), WireError> {
        if let Some(more) = self.more
            && (more == 0 || self.devices.len() != MAX_DEVICE_LIST)
        {
            return Err(WireError::Field("more"));
        }
        self.devices.iter().try_for_each(DeviceJson::validate)
    }
}

/// The `200` answer to `POST /api/auth/devices/revoke-all` and
/// `POST /api/auth/devices/forget-old`.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeAllRes {
    /// How many devices and sessions were revoked.
    pub revoked: u32,
}

/// An invitation token on the wire: exactly [`INVITE_CHARS`] characters of
/// base62, the form the kit makes (`vole_kit::auth::invites::is_well_formed`).
/// Anything else is refused when it is read (`bad_request`). The text is a
/// secret: its `Debug` shows nothing, it is zeroed when dropped, and the
/// server only hashes it (`vole_kit::auth::invites::hash`) to find the
/// invitation, so it is never compared as text.
///
/// Spec: Fase 1 § 1 (Invitation: the token travels in the fragment only),
/// § 11 (never in a log, a path or a query string).
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct InviteToken(String);

impl InviteToken {
    /// The text of the token, to hash it.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for InviteToken {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut text = zeroize::Zeroizing::new(String::deserialize(deserializer)?);
        if text.len() != INVITE_CHARS || !vole_kit::auth::invites::is_well_formed(&text) {
            return Err(de::Error::custom(
                "an invitation token is 43 characters of base62",
            ));
        }
        Ok(InviteToken(std::mem::take(&mut *text)))
    }
}

impl Drop for InviteToken {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

/// `POST /api/auth/invite/check`: the token of an invitation link, which the
/// page reads from the fragment of the link before the user chooses a master
/// password.
///
/// Spec: Fase 1 § 4.2 (registration with an invitation).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InviteCheckReq {
    /// The token.
    pub invite: InviteToken,
}

/// The `200` answer to [`InviteCheckReq`] for a pending invitation; every
/// other token is `403 invite_invalid`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InviteCheckRes {
    /// When the invitation runs out (Unix seconds).
    #[serde(deserialize_with = "u53::deserialize")]
    pub expires_at: u64,
    /// The e-mail of the administrator who made it, at most
    /// [`MAX_ACTOR_NAME`] characters; `""` when that account is gone.
    #[serde(deserialize_with = "actor_name::deserialize")]
    pub invited_by: String,
}

/// Who caused an event in the account log.
///
/// Spec: Fase 1 § 11 (the account log).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorJson {
    /// An administrator, on the admin pages; `actor_name` is that
    /// administrator's e-mail, or `""` when that account is gone.
    Admin,
    /// A command on the server (`ferret sign-in-code issue`).
    ServerCommand,
    /// The server itself (a restore).
    Server,
    /// The account itself (a redeemed sign-in code).
    Account,
}

/// One event of `GET /api/account/events`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountEventJson {
    /// The event; a later event has a larger id.
    #[serde(deserialize_with = "u53::deserialize")]
    pub id: u64,
    /// When it happened (Unix seconds).
    #[serde(deserialize_with = "u53::deserialize")]
    pub at: u64,
    /// What happened: 1 to 64 characters of `a-z` and `_`.
    #[serde(deserialize_with = "event_kind::deserialize")]
    pub kind: String,
    /// Who caused it.
    pub actor: ActorJson,
    /// For [`ActorJson::Admin`] the administrator's e-mail, at most
    /// [`MAX_ACTOR_NAME`] characters; otherwise `""`.
    #[serde(deserialize_with = "actor_name::deserialize")]
    pub actor_name: String,
}

/// `GET /api/account/events?before=<id>&limit=<1-100>`: one page of the
/// account's own log, newest first, at most [`MAX_EVENTS_PAGE`] events
/// (checked when the page is read), and whether older events follow.
///
/// Spec: Fase 1 § 11 (the account log).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountEventsRes {
    /// The events, newest first.
    #[serde(deserialize_with = "event_list::deserialize")]
    pub events: Vec<AccountEventJson>,
    /// Whether older events follow.
    pub more: bool,
}

// ------------------------------------------------------------------ sharing
//
// The shapes of the sharing routes (`/api/sharing/*`, Spec: Fase 1 § 8.9).
// `keys` in an answer is always the public part ([`UserKeysJson`]); only the
// caller's own `keys/self` carries `keys_wrap`. The fields of the user keys
// refuse a wrong size with `user_keys_invalid` (§ 4.6); every other field of
// these shapes refuses a wrong value with `bad_request`, a contact book that is
// too large with `too_large`.

/// The length of the seal of an item key to a recipient (`ik_seal`): HPKE's
/// `enc` (32), the item key sealed (32) and its tag (16).
pub const IK_SEAL_LEN: usize = 80;

/// The length of the sealed seeds of the user keys (`keys_wrap`): nonce 24,
/// the two seeds 64, tag 16.
pub const KEYS_WRAP_LEN: usize = 104;

/// The length of an Ed25519 signature: `self_sig`, `grant_sig` and `row_sig`.
pub const SIGNATURE_LEN: usize = 64;

/// The length of the commitment to an item key (`ik_commit`).
pub const IK_COMMIT_LEN: usize = 32;

/// The largest `key_generation`: 2^32 - 1. The smallest is 1.
pub const MAX_KEY_GENERATION: u64 = 4_294_967_295;

/// The most recipients one item is shared with. A stop or a re-key names at
/// most this many shares in `stop` and `reseal` together.
pub const MAX_RECIPIENTS_PER_ITEM: usize = 10;

/// The most shares one account makes, and the most in its outgoing list.
pub const MAX_SHARES_OUT: usize = 1_000;

/// The most shares one account receives, and the most in its inbox.
pub const MAX_SHARES_IN: usize = 1_000;

/// The most shares one account makes to one other account, so that no one
/// sharer can fill a recipient's inbox (`413 pair_quota_exceeded`). A
/// recipient who does not want what someone shares removes them as a
/// contact: their shares then stay hidden (no recipient route ends a share).
pub const MAX_SHARES_PER_PAIR: usize = 200;

/// The most items in the outgoing list: the items of the account that are or
/// were shared, at most the item quota of an account (§ 8.2).
pub const MAX_OUTGOING_ITEMS: usize = 10_000;

/// The largest contact book the server stores, in bytes.
pub const MAX_CONTACTS_BLOB: usize = 65_536;

/// The longest e-mail on the wire, in bytes (the limit of an address; the
/// core's contact book holds the same).
pub const MAX_EMAIL_BYTES: usize = 254;

/// The code of the answer to a row that waits for the sharer's signature.
pub const ROW_UNSIGNED: &str = "row_unsigned";

/// A `#[serde(with = ...)]` module for a `[u8; N]`.
macro_rules! fixed_array_b64 {
    ($(#[$meta:meta])* $name:ident, $len:expr, $code:literal) => {
        $(#[$meta])*
        pub mod $name {
            use super::{Deserialize, Deserializer, Serializer, b64url, de};

            /// Writes the bytes as base64url.
            pub fn serialize<S: Serializer>(
                bytes: &[u8; $len],
                serializer: S,
            ) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&b64url::encode(bytes))
            }

            /// Reads strict base64url of exactly the size; another size, and
            /// text that is not base64url, is refused with the code of the
            /// field.
            pub fn deserialize<'de, D: Deserializer<'de>>(
                deserializer: D,
            ) -> Result<[u8; $len], D::Error> {
                let text = String::deserialize(deserializer)?;
                let bytes = b64url::decode(&text)
                    .map_err(|_| de::Error::custom(concat!($code, ": not base64url")))?;
                let got = bytes.len();
                <[u8; $len]>::try_from(bytes).map_err(|_| {
                    de::Error::custom(format_args!(
                        "{}: expected {} bytes, got {got}",
                        $code, $len
                    ))
                })
            }
        }
    };
}

fixed_array_b64!(
    /// A public key of the user keys (`sign_public`, `seal_public`): 32
    /// bytes, `user_keys_invalid`.
    serde_user_public, 32, "user_keys_invalid"
);
fixed_array_b64!(
    /// The self-signature of the user keys: 64 bytes, `user_keys_invalid`.
    serde_self_sig, 64, "user_keys_invalid"
);
fixed_array_b64!(
    /// The sealed seeds of the user keys: 104 bytes, `user_keys_invalid`.
    serde_keys_wrap, 104, "user_keys_invalid"
);
fixed_array_b64!(
    /// The seal of an item key to a recipient: 80 bytes, `bad_request`.
    serde_ik_seal, 80, "bad_request"
);
fixed_array_b64!(
    /// A signature of a share or a row: 64 bytes, `bad_request`.
    serde_signature, 64, "bad_request"
);

/// Reads a `key_generation`: a whole number of 1 to [`MAX_KEY_GENERATION`].
/// A value that is no wire integer is `bad_request`; one out of the range
/// carries `code`.
fn generation<'de, D: Deserializer<'de>>(deserializer: D, code: &str) -> Result<u64, D::Error> {
    let value = u64::deserialize(deserializer)?;
    if value > MAX_JSON_INT {
        return Err(de::Error::custom("integer larger than 2^53 - 1"));
    }
    if value == 0 || value > MAX_KEY_GENERATION {
        return Err(de::Error::custom(format_args!(
            "{code}: key_generation is 1 to 2^32 - 1"
        )));
    }
    Ok(value)
}

/// `deserialize_with = "user_key_generation::deserialize"`: the generation of
/// the user keys, 1 to [`MAX_KEY_GENERATION`], else `user_keys_invalid`.
pub mod user_key_generation {
    use super::{Deserializer, generation};

    /// Reads the generation.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        generation(deserializer, "user_keys_invalid")
    }
}

/// `deserialize_with = "key_generation::deserialize"`: the generation of a
/// recipient's keys that a share is sealed to, 1 to [`MAX_KEY_GENERATION`],
/// else `bad_request`.
pub mod key_generation {
    use super::{Deserializer, generation};

    /// Reads the generation.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        generation(deserializer, "bad_request")
    }
}

/// `deserialize_with = "revision::deserialize"`: the revision of a row, a
/// whole number of 1 to [`MAX_JSON_INT`] (a row's first revision is 1), else
/// `bad_request`.
pub mod revision {
    use super::{Deserialize, Deserializer, MAX_JSON_INT, de};

    /// Reads a revision and refuses 0 and a number a JavaScript number cannot
    /// hold.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        let value = u64::deserialize(deserializer)?;
        if value == 0 || value > MAX_JSON_INT {
            return Err(de::Error::custom("a revision is 1 to 2^53 - 1"));
        }
        Ok(value)
    }
}

/// `deserialize_with = "email::deserialize"`: an e-mail of 1 to
/// [`MAX_EMAIL_BYTES`] bytes. The server compares it as it compares a sign-in
/// name; the wire only bounds it.
pub mod email {
    use super::{Deserialize, Deserializer, MAX_EMAIL_BYTES, de};

    /// Reads an e-mail and refuses an empty or a long one.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
        let email = String::deserialize(deserializer)?;
        if email.is_empty() || email.len() > MAX_EMAIL_BYTES {
            return Err(de::Error::custom("an e-mail has 1 to 254 bytes"));
        }
        Ok(email)
    }
}

/// Checks the size of a contact book: 1 to [`MAX_CONTACTS_BLOB`] bytes.
fn contacts_blob_size(blob: Vec<u8>) -> Result<Vec<u8>, String> {
    if blob.is_empty() {
        return Err("bad_request: an empty contact book".to_string());
    }
    if blob.len() > MAX_CONTACTS_BLOB {
        return Err(format!(
            "too_large: a contact book has at most {MAX_CONTACTS_BLOB} bytes"
        ));
    }
    Ok(blob)
}

/// `#[serde(with = "contacts_blob")]`: a contact book, base64url of 1 to
/// [`MAX_CONTACTS_BLOB`] bytes; a larger one is `too_large`.
pub mod contacts_blob {
    use super::{Deserialize, Deserializer, Serializer, b64url, contacts_blob_size, de};

    /// Writes the book as base64url.
    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&b64url::encode(bytes))
    }

    /// Reads the book and refuses an empty or a large one.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(deserializer)?;
        let bytes = b64url::decode(&text).map_err(de::Error::custom)?;
        contacts_blob_size(bytes).map_err(de::Error::custom)
    }
}

/// `#[serde(with = "contacts_blob_opt")]`: [`contacts_blob`], or `null`. Pair
/// it with `default` and `skip_serializing_if = "Option::is_none"`.
pub mod contacts_blob_opt {
    use super::{Deserialize, Deserializer, Serializer, b64url, contacts_blob_size, de};

    /// Writes the book as base64url, or `null`.
    pub fn serialize<S: Serializer>(
        bytes: &Option<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match bytes {
            Some(bytes) => serializer.serialize_str(&b64url::encode(bytes)),
            None => serializer.serialize_none(),
        }
    }

    /// Reads the book, or `null`.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .map(|text| {
                let bytes = b64url::decode(&text).map_err(de::Error::custom)?;
                contacts_blob_size(bytes).map_err(de::Error::custom)
            })
            .transpose()
    }
}

/// `deserialize_with = "capped::<_, T, MAX>"`: a list of at most `MAX`
/// entries.
pub fn capped<'de, D, T, const MAX: usize>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    let list = Vec::<T>::deserialize(deserializer)?;
    if list.len() > MAX {
        return Err(de::Error::custom(format_args!(
            "a list of more than {MAX} entries"
        )));
    }
    Ok(list)
}

/// `#[serde(with = "share_id_list")]`: the shares a stop ends, as ids, at most
/// [`MAX_RECIPIENTS_PER_ITEM`].
pub mod share_id_list {
    use super::{Deserialize, Deserializer, MAX_RECIPIENTS_PER_ITEM, Serializer, de, hex16};

    /// Writes the ids.
    pub fn serialize<S: Serializer>(ids: &[[u8; 16]], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(ids.iter().map(hex16::encode))
    }

    /// Reads the ids and refuses a longer list.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<[u8; 16]>, D::Error> {
        let texts = Vec::<String>::deserialize(deserializer)?;
        if texts.len() > MAX_RECIPIENTS_PER_ITEM {
            return Err(de::Error::custom("a stop names at most 10 shares"));
        }
        texts
            .iter()
            .map(|text| hex16::decode(text).map_err(de::Error::custom))
            .collect()
    }
}

/// `deserialize_with = "row_unsigned_code::deserialize"`: the `error` of a
/// `row_unsigned` answer is that code and nothing else.
pub mod row_unsigned_code {
    use super::{Deserialize, Deserializer, ROW_UNSIGNED, de};

    /// Reads the code and refuses any other text.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
        let code = String::deserialize(deserializer)?;
        if code != ROW_UNSIGNED {
            return Err(de::Error::custom("error is not row_unsigned"));
        }
        Ok(code)
    }
}

/// The public part of an account's user keys: what every answer that names
/// another account's keys carries (`keys`, `sharer_keys`, `recipient_keys`).
///
/// Spec: Fase 1 § 4.5 (a key pair per user).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserKeysJson {
    /// The generation of the keys, 1 to [`MAX_KEY_GENERATION`].
    #[serde(deserialize_with = "user_key_generation::deserialize")]
    pub key_generation: u64,
    /// The Ed25519 public key that signs (`pk_s`).
    #[serde(with = "serde_user_public")]
    pub sign_public: [u8; 32],
    /// The X25519 public key that item keys are sealed to (`pk_x`).
    #[serde(with = "serde_user_public")]
    pub seal_public: [u8; 32],
    /// The self-signature over the account, the generation and `pk_x`.
    #[serde(with = "serde_self_sig")]
    pub self_sig: [u8; 64],
}

/// `GET /api/sharing/keys/self`: the caller's own user keys, with the seeds
/// sealed under the vault key (`keys_wrap`) and the `vk_epoch` they are
/// sealed under. The same shape is the body of `PUT /api/sharing/keys/self`
/// ([`UserKeysPutReq`]).
///
/// Spec: Fase 1 § 4.5, § 4.6 (`user-keys.put`), § 8.9.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserKeysSelfRes {
    /// The generation of the keys, 1 to [`MAX_KEY_GENERATION`].
    #[serde(deserialize_with = "user_key_generation::deserialize")]
    pub key_generation: u64,
    /// The Ed25519 public key that signs.
    #[serde(with = "serde_user_public")]
    pub sign_public: [u8; 32],
    /// The X25519 public key that item keys are sealed to.
    #[serde(with = "serde_user_public")]
    pub seal_public: [u8; 32],
    /// The self-signature.
    #[serde(with = "serde_self_sig")]
    pub self_sig: [u8; 64],
    /// The two seeds sealed under the vault key: [`KEYS_WRAP_LEN`] bytes.
    #[serde(with = "serde_keys_wrap")]
    pub keys_wrap: [u8; 104],
    /// The epoch of the vault key the seeds are sealed under.
    #[serde(deserialize_with = "u53::deserialize")]
    pub vk_epoch: u64,
}

impl UserKeysSelfRes {
    /// The public part, as another account sees it.
    pub fn public(&self) -> UserKeysJson {
        UserKeysJson {
            key_generation: self.key_generation,
            sign_public: self.sign_public,
            seal_public: self.seal_public,
            self_sig: self.self_sig,
        }
    }
}

/// `PUT /api/sharing/keys/self`, signed (`user-keys.put`): the fields of
/// [`UserKeysSelfRes`]. `201` for the first keys, `200` for a rotation, with no
/// body.
pub type UserKeysPutReq = UserKeysSelfRes;

/// `POST /api/sharing/lookup`: an exact e-mail, in the body only (never in a
/// path, a query string or a log).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LookupReq {
    /// The e-mail of the account to find, 1 to [`MAX_EMAIL_BYTES`] bytes.
    #[serde(deserialize_with = "email::deserialize")]
    pub email: String,
}

/// The `200` answer to [`LookupReq`]: the account and its public keys.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LookupRes {
    /// The account.
    #[serde(with = "serde_hex16")]
    pub account_id: [u8; 16],
    /// Its e-mail.
    #[serde(deserialize_with = "email::deserialize")]
    pub email: String,
    /// Its public keys.
    pub keys: UserKeysJson,
}

/// `GET /api/sharing/contacts`: the caller's contact book, or `rev` 0 and no
/// blob when the account has none. Call [`ContactsRes::validate`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContactsRes {
    /// The revision of the book; 0 when there is none.
    #[serde(deserialize_with = "u53::deserialize")]
    pub rev: u64,
    /// The sealed book, at most [`MAX_CONTACTS_BLOB`] bytes.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "contacts_blob_opt"
    )]
    pub blob: Option<Vec<u8>>,
}

impl ContactsRes {
    /// Checks that a book is there exactly when `rev` is not 0. A failure is
    /// `bad_request`.
    pub fn validate(&self) -> Result<(), WireError> {
        if (self.rev == 0) == self.blob.is_none() {
            Ok(())
        } else {
            Err(WireError::Field("rev, blob"))
        }
    }
}

/// `PUT /api/sharing/contacts`: the book sealed for revision `base_rev + 1`,
/// which the server stores exactly (`409 {current_rev}` when `base_rev` is not
/// the stored revision, `413 too_large`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContactsPutReq {
    /// The revision the client built on; 0 for the first book.
    #[serde(deserialize_with = "u53::deserialize")]
    pub base_rev: u64,
    /// The sealed book, 1 to [`MAX_CONTACTS_BLOB`] bytes.
    #[serde(with = "contacts_blob")]
    pub blob: Vec<u8>,
}

/// The `200` answer to [`ContactsPutReq`]: always `base_rev + 1`.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContactsPutRes {
    /// The revision stored.
    #[serde(deserialize_with = "revision::deserialize")]
    pub rev: u64,
}

/// The `409` answer of the sharing routes whose write names a revision that is
/// not the current one: a contact book, a share or a row signature.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurrentRevRes {
    /// The revision on the server.
    #[serde(deserialize_with = "u53::deserialize")]
    pub current_rev: u64,
}

/// `POST /api/sharing/shares`: the item key sealed to a confirmed recipient and
/// signed, with the sharer's signature of the item's current row.
///
/// Spec: Fase 1 § 4.4 (sharing IK, the row signature), § 8.9 (making a share).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareCreateReq {
    /// The id the sharer's client made.
    #[serde(with = "serde_hex16")]
    pub share_id: [u8; 16],
    /// The item, in the sharer's vault.
    #[serde(with = "serde_hex16")]
    pub item_id: [u8; 16],
    /// The recipient's account.
    #[serde(with = "serde_hex16")]
    pub recipient_id: [u8; 16],
    /// The generation of the recipient's keys the item key is sealed to.
    #[serde(deserialize_with = "key_generation::deserialize")]
    pub key_generation: u64,
    /// The item key sealed to the recipient: [`IK_SEAL_LEN`] bytes.
    #[serde(with = "serde_ik_seal")]
    pub ik_seal: [u8; 80],
    /// The sharer's signature of the grant.
    #[serde(with = "serde_signature")]
    pub grant_sig: [u8; 64],
    /// The revision of the item the row signature covers.
    #[serde(deserialize_with = "revision::deserialize")]
    pub rev: u64,
    /// The commitment to the item key the row is under.
    #[serde(with = "serde_b32")]
    pub ik_commit: [u8; 32],
    /// The sharer's signature of the row.
    #[serde(with = "serde_signature")]
    pub row_sig: [u8; 64],
}

/// The `201` answer to [`ShareCreateReq`].
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareCreateRes {
    /// The share that was made.
    #[serde(with = "serde_hex16")]
    pub share_id: [u8; 16],
}

/// One share of `GET /api/sharing/outgoing`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutgoingShareJson {
    /// The share.
    #[serde(with = "serde_hex16")]
    pub share_id: [u8; 16],
    /// The item shared.
    #[serde(with = "serde_hex16")]
    pub item_id: [u8; 16],
    /// The recipient's account.
    #[serde(with = "serde_hex16")]
    pub recipient_id: [u8; 16],
    /// The recipient's e-mail.
    #[serde(deserialize_with = "email::deserialize")]
    pub recipient_email: String,
    /// The generation of the recipient's keys the share is sealed to.
    #[serde(deserialize_with = "key_generation::deserialize")]
    pub key_generation: u64,
    /// The recipient's current public keys.
    pub recipient_keys: UserKeysJson,
    /// Whether a restore paused the share.
    pub paused: bool,
    /// When the share was made (Unix seconds).
    #[serde(deserialize_with = "u53::deserialize")]
    pub created_at: u64,
}

/// One item of `GET /api/sharing/outgoing`: an item of the caller's that is or
/// was shared, with its newest signed revision.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutgoingItemJson {
    /// The item.
    #[serde(with = "serde_hex16")]
    pub item_id: [u8; 16],
    /// The newest revision that has the sharer's signature.
    #[serde(deserialize_with = "revision::deserialize")]
    pub signed_rev: u64,
    /// The commitment to the item key of that revision.
    #[serde(with = "serde_b32")]
    pub ik_commit: [u8; 32],
    /// Whether a share of the item ended without a re-key, so the client
    /// re-keys it.
    pub rekey_due: bool,
}

/// `GET /api/sharing/outgoing`: the caller's shares, at most
/// [`MAX_SHARES_OUT`], and its items that are or were shared, at most
/// [`MAX_OUTGOING_ITEMS`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutgoingRes {
    /// The shares.
    #[serde(deserialize_with = "capped::<_, OutgoingShareJson, MAX_SHARES_OUT>")]
    pub shares: Vec<OutgoingShareJson>,
    /// The items.
    #[serde(deserialize_with = "capped::<_, OutgoingItemJson, MAX_OUTGOING_ITEMS>")]
    pub items: Vec<OutgoingItemJson>,
}

/// One share of `GET /api/sharing/inbox`: an active share to the caller, with
/// the item's newest signed revision and the sharer's current public keys.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboxShareJson {
    /// The share.
    #[serde(with = "serde_hex16")]
    pub share_id: [u8; 16],
    /// The sharer's account.
    #[serde(with = "serde_hex16")]
    pub sharer_id: [u8; 16],
    /// The sharer's vault, which the item's AAD names.
    #[serde(with = "serde_hex16")]
    pub sharer_vault_id: [u8; 16],
    /// The sharer's e-mail, as the server has it (the client shows the one of
    /// its contact book).
    #[serde(deserialize_with = "email::deserialize")]
    pub sharer_email: String,
    /// The sharer's current public keys.
    pub sharer_keys: UserKeysJson,
    /// The item.
    #[serde(with = "serde_hex16")]
    pub item_id: [u8; 16],
    /// The item's newest signed revision.
    #[serde(deserialize_with = "revision::deserialize")]
    pub rev: u64,
    /// The generation of the caller's keys the item key is sealed to.
    #[serde(deserialize_with = "key_generation::deserialize")]
    pub key_generation: u64,
    /// The item key sealed to the caller.
    #[serde(with = "serde_ik_seal")]
    pub ik_seal: [u8; 80],
    /// The sharer's signature of the grant.
    #[serde(with = "serde_signature")]
    pub grant_sig: [u8; 64],
    /// When the share was made (Unix seconds).
    #[serde(deserialize_with = "u53::deserialize")]
    pub created_at: u64,
}

/// `GET /api/sharing/inbox`: the active shares to the caller, at most
/// [`MAX_SHARES_IN`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboxRes {
    /// The shares.
    #[serde(deserialize_with = "capped::<_, InboxShareJson, MAX_SHARES_IN>")]
    pub shares: Vec<InboxShareJson>,
}

/// `GET /api/sharing/rows/{share_id}`: the item's current row when it is its
/// newest signed revision, with the sharer's signature.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedRowRes {
    /// The share.
    #[serde(with = "serde_hex16")]
    pub share_id: [u8; 16],
    /// The item.
    #[serde(with = "serde_hex16")]
    pub item_id: [u8; 16],
    /// The revision of the row.
    #[serde(deserialize_with = "revision::deserialize")]
    pub rev: u64,
    /// The envelope.
    #[serde(with = "serde_b64")]
    pub blob: Vec<u8>,
    /// The item tag of the row (under the sharer's `K_head`).
    #[serde(with = "serde_b32")]
    pub tag: [u8; 32],
    /// The commitment to the item key the row is under.
    #[serde(with = "serde_b32")]
    pub ik_commit: [u8; 32],
    /// The sharer's signature of the row.
    #[serde(with = "serde_signature")]
    pub row_sig: [u8; 64],
}

/// The `409` answer of `GET /api/sharing/rows/{share_id}` while a newer write
/// waits for the sharer's signature: keep what you have.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RowUnsignedRes {
    /// Always [`ROW_UNSIGNED`].
    #[serde(deserialize_with = "row_unsigned_code::deserialize")]
    pub error: String,
    /// The newest signed revision.
    #[serde(deserialize_with = "revision::deserialize")]
    pub signed_rev: u64,
}

impl RowUnsignedRes {
    /// The answer for `signed_rev`.
    pub fn new(signed_rev: u64) -> Self {
        Self {
            error: ROW_UNSIGNED.to_string(),
            signed_rev,
        }
    }
}

/// The write of a stop, a re-key or a resume: the item under a new item key,
/// as an ordinary live write (§ 8.2).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StopWriteJson {
    /// The revision the client built on.
    #[serde(deserialize_with = "u53::deserialize")]
    pub base_rev: u64,
    /// The envelope.
    #[serde(with = "serde_b64")]
    pub blob: Vec<u8>,
    /// The item tag.
    #[serde(with = "serde_b32")]
    pub tag: [u8; 32],
    /// Makes a retry of this request safe.
    #[serde(with = "serde_hex16")]
    pub idem: [u8; 16],
}

/// A share that a stop, a re-key or a resume keeps: the new item key sealed to
/// its recipient, at the generation the recipient is confirmed at.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResealJson {
    /// The share.
    #[serde(with = "serde_hex16")]
    pub share_id: [u8; 16],
    /// The generation of the recipient's keys the new item key is sealed to.
    #[serde(deserialize_with = "key_generation::deserialize")]
    pub key_generation: u64,
    /// The new item key sealed to the recipient.
    #[serde(with = "serde_ik_seal")]
    pub ik_seal: [u8; 80],
    /// The sharer's signature of the new grant.
    #[serde(with = "serde_signature")]
    pub grant_sig: [u8; 64],
}

/// Checks the shares a stop, a re-key or a resume names: at most
/// [`MAX_RECIPIENTS_PER_ITEM`] in all, each once.
fn shares_are_distinct(stop: &[[u8; 16]], reseal: &[ResealJson]) -> Result<(), WireError> {
    if stop.len() + reseal.len() > MAX_RECIPIENTS_PER_ITEM {
        return Err(WireError::Field("stop, reseal"));
    }
    let mut ids: Vec<&[u8; 16]> = stop
        .iter()
        .chain(reseal.iter().map(|r| &r.share_id))
        .collect();
    ids.sort_unstable();
    if ids.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(WireError::Field("stop, reseal"));
    }
    Ok(())
}

/// `POST /api/sharing/stop`: the shares in `stop` end, the item is written
/// under a new item key and signed, and every other active share of it is
/// sealed again (`reseal`). With an empty `stop` it is a re-key. Call
/// [`StopReq::validate`].
///
/// Spec: Fase 1 § 4.4 (re-key), § 8.9 (stopping a share, and re-keying).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StopReq {
    /// The item.
    #[serde(with = "serde_hex16")]
    pub item_id: [u8; 16],
    /// The shares that end; empty for a re-key.
    #[serde(with = "share_id_list")]
    pub stop: Vec<[u8; 16]>,
    /// The item under the new item key.
    pub write: StopWriteJson,
    /// The commitment to the new item key.
    #[serde(with = "serde_b32")]
    pub ik_commit: [u8; 32],
    /// The sharer's signature of the new row.
    #[serde(with = "serde_signature")]
    pub row_sig: [u8; 64],
    /// The shares that stay, sealed again.
    #[serde(deserialize_with = "capped::<_, ResealJson, MAX_RECIPIENTS_PER_ITEM>")]
    pub reseal: Vec<ResealJson>,
}

impl StopReq {
    /// Checks that `stop` and `reseal` name at most
    /// [`MAX_RECIPIENTS_PER_ITEM`] shares together, each once. Whether they
    /// are exactly the item's active shares is the server's to check
    /// (`409 shares_changed`). A failure is `bad_request`.
    pub fn validate(&self) -> Result<(), WireError> {
        shares_are_distinct(&self.stop, &self.reseal)
    }
}

/// `POST /api/sharing/shares/{share_id}/resume`: the body of a re-key, with the
/// resumed share in `reseal`. Call [`ResumeReq::validate`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResumeReq {
    /// The item.
    #[serde(with = "serde_hex16")]
    pub item_id: [u8; 16],
    /// The item under the new item key.
    pub write: StopWriteJson,
    /// The commitment to the new item key.
    #[serde(with = "serde_b32")]
    pub ik_commit: [u8; 32],
    /// The sharer's signature of the new row.
    #[serde(with = "serde_signature")]
    pub row_sig: [u8; 64],
    /// The resumed share and every other active share, sealed again.
    #[serde(deserialize_with = "capped::<_, ResealJson, MAX_RECIPIENTS_PER_ITEM>")]
    pub reseal: Vec<ResealJson>,
}

impl ResumeReq {
    /// Checks that `reseal` names 1 to [`MAX_RECIPIENTS_PER_ITEM`] shares, each
    /// once (the resumed share is one of them). A failure is `bad_request`.
    pub fn validate(&self) -> Result<(), WireError> {
        if self.reseal.is_empty() {
            return Err(WireError::Field("reseal"));
        }
        shares_are_distinct(&[], &self.reseal)
    }
}

/// The `200` answer to a stop, a re-key or a resume: the write's new revision
/// and its sequence number.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StopRes {
    /// The new revision.
    #[serde(deserialize_with = "revision::deserialize")]
    pub rev: u64,
    /// The sequence number of the change.
    #[serde(deserialize_with = "u53::deserialize")]
    pub seq: u64,
}

/// `PUT /api/sharing/row-sig`: the sharer's signature of a revision of a shared
/// item, after an ordinary write. `200` with no body, `404`, `409
/// {current_rev}`, `422 row_sig_invalid`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RowSigReq {
    /// The item.
    #[serde(with = "serde_hex16")]
    pub item_id: [u8; 16],
    /// The revision signed.
    #[serde(deserialize_with = "revision::deserialize")]
    pub rev: u64,
    /// The commitment to the item key the row is under.
    #[serde(with = "serde_b32")]
    pub ik_commit: [u8; 32],
    /// The signature.
    #[serde(with = "serde_signature")]
    pub row_sig: [u8; 64],
}

redacted_debug!(
    UserKeysJson,
    UserKeysSelfRes,
    LookupReq,
    LookupRes,
    ContactsRes,
    ContactsPutReq,
    ContactsPutRes,
    CurrentRevRes,
    ShareCreateReq,
    ShareCreateRes,
    OutgoingShareJson,
    OutgoingItemJson,
    OutgoingRes,
    InboxShareJson,
    InboxRes,
    SharedRowRes,
    RowUnsignedRes,
    StopWriteJson,
    ResealJson,
    StopReq,
    ResumeReq,
    StopRes,
    RowSigReq,
);

redacted_debug!(
    InviteToken,
    InviteCheckReq,
    InviteCheckRes,
    AccountEventJson,
    AccountEventsRes,
);

redacted_debug!(
    DeviceLoginFinishReq,
    DeviceLoginFinishRes,
    TokenRefreshReq,
    TokenRes,
    TokenRevokeReq,
    DeviceJson,
    DevicesRes,
    RevokeAllRes,
    TokenJson,
);

/// The body of every error: `{"error":"<code>"}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorRes {
    /// One of [`ERROR_CODES`].
    pub error: String,
}

redacted_debug!(
    SealedRowJson,
    WrapJson,
    CheckpointJson,
    CheckpointHeadJson,
    RegisterStartReq,
    RegisterStartRes,
    RegisterFinishReq,
    RegisterFinishRes,
    LoginStartReq,
    LoginStartRes,
    LoginFinishReq,
    LoginFinishRes,
    HandoffReq,
    HandoffRes,
    HandoffRedeemReq,
    HandoffRedeemRes,
    SessionRes,
    MethodsRes,
    ChangeJson,
    ChangesRes,
    PutItemReq,
    PutItemRes,
    ConflictRes,
    BatchOpJson,
    BatchReq,
    BatchResultJson,
    BatchRes,
    CheckpointPutRes,
    CheckpointStaleRes,
    CheckpointPutReq,
    RestoreEpochChangedRes,
    RestoreRowJson,
    RestoreRowsRes,
    ItemsRes,
    SyncEventJson,
    ChallengeRes,
    ReregisterStartReq,
    ReregisterStartRes,
    PasswordPutReq,
    PasswordPutRes,
    RecoveryPutReq,
    RecoveryRes,
    RecoverReq,
    RecoverRes,
    RedeemReq,
    RedeemRes,
    ImportWindowReq,
    ImportWindowRes,
);

/// Every code an error body can carry. The list is stable: the web vault
/// switches on these strings, and `tests/fixtures/wire/error_codes.json` is the
/// golden copy both sides check.
pub const ERROR_CODES: &[&str] = &[
    "unauthorized",
    "denied",
    "forbidden",
    "insecure_transport",
    "handoff_invalid",
    "manifest_not_writable",
    "malformed_registration_request",
    "malformed_registration_record",
    "malformed_ke1",
    "malformed_ke3",
    "malformed_login_id",
    "malformed_nonce",
    "malformed_proof",
    "malformed_login_name",
    "malformed_recovery_key",
    "registration_closed",
    "throttled",
    "profile_rejected",
    "unsupported_envelope",
    "tombstone_invalid",
    "too_large",
    "quota_exceeded",
    "idem_reuse",
    "conflict",
    "protocol_header_missing",
    "forbidden_origin",
    "not_found",
    "bad_request",
    "internal",
    "gone",
    "busy",
    "checkpoint_stale",
    "checkpoint_invalid",
    "restore_epoch_changed",
    "reauth_required",
    "second_factor_required",
    "write_conflict",
    "import_window_open",
    "import_window_invalid",
    "dpop_invalid",
    "token_expired",
    "token_reused",
    "device_revoked",
    "invite_invalid",
    "email_taken",
    "no_sharing_keys",
    "key_changed",
    "shares_changed",
    "row_unsigned",
    "grant_invalid",
    "row_sig_invalid",
    "user_keys_invalid",
    "pair_quota_exceeded",
];
