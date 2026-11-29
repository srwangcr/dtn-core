//! BPSec Block Confidentiality Block (BCB, RFC 9172) with the RFC 9173
//! `BCB-AES-GCM` security context.
//!
//! The profile implemented here is deliberately narrow and fully stated so it
//! cannot be mistaken for a generic BPSec implementation:
//!
//! * one security target: the payload block (number 1);
//! * context identifier 2 (`BCB-AES-GCM`), AES variants `A128GCM` (1) and
//!   `A256GCM` (3), 128-bit authentication tag carried as security result 1;
//! * parameters: IV (id 1, 12 bytes), AES variant (id 2) and AAD scope flags
//!   (id 4). The AES-wrapped key parameter (id 3) is **not** supported: keys are
//!   provisioned by local policy, which RFC 9173 section 4.5 explicitly allows;
//! * AAD scope `0x00` (payload only) or `0x01` (canonical primary block plus
//!   payload), matching the scope convention used by the BIB in this crate.
//!
//! The payload is a definite-length CBOR byte string. Only its contents are
//! encrypted; the CBOR byte-string header and every other block field are left
//! untouched, so GCM ciphertext has the same length as the plaintext.
//!
//! Recommended order at the security source: apply [`crate::bpsec::bcb::BcbSigner`] first and the
//! BIB afterwards, so the BIB authenticates the ciphertext. At the acceptor,
//! verify the BIB first and then call [`crate::bpsec::bcb::BcbVerifier`].
//!
//! ```
//! use dtn_core::bpsec::bcb::{BcbKey, BcbSigner, BcbVerifier};
//!
//! let bundle = [
//!     0x9f, 0x88, 0x07, 0x00, 0x00,
//!     0x82, 0x01, 0x00, 0x82, 0x01, 0x00, 0x82, 0x01, 0x00,
//!     0x82, 0x00, 0x01, 0x19, 0xea, 0x60,
//!     0x85, 0x01, 0x01, 0x00, 0x00, 0x45, b'h', b'e', b'l', b'l', b'o', 0xff,
//! ];
//! let key = BcbKey::A256([0x42; 32]);
//! let iv = [0x11; 12];
//! let mut encrypted = [0u8; 160];
//! let len = BcbSigner::new(key, iv, 0).attach(&bundle, &mut encrypted).unwrap();
//! let mut plaintext = [0u8; 64];
//! let plain_len = BcbVerifier::required(key)
//!     .decrypt(&encrypted[..len], &mut plaintext)
//!     .unwrap();
//! assert_eq!(&plaintext[..plain_len], b"hello");
//! ```

use aes_gcm::{
    aead::{AeadInPlace, KeyInit},
    Aes128Gcm, Aes256Gcm, Nonce, Tag,
};

use super::{
    find_payload_block, put_byte_string_header, put_raw, put_uint, take_array, take_byte_string,
    take_uint,
};
use crate::error::{DtnError, DtnResult};
use crate::parser::primary_block::parse_primary_block;

/// BPv7 block type code of the Bundle Confidentiality Block.
pub const BCB_BLOCK_TYPE: u64 = 12;
/// Block number of the BCB inserted by this crate (the BIB uses number 2).
pub const BCB_BLOCK_NUMBER: u64 = 3;
/// RFC 9173 security context identifier of `BCB-AES-GCM`.
pub const SECURITY_CONTEXT_BCB_AES_GCM: u64 = 2;
/// RFC 9173 parameter id of the initialization vector.
pub const BCB_PARAM_IV: u64 = 1;
/// RFC 9173 parameter id of the AES variant.
pub const BCB_PARAM_AES_VARIANT: u64 = 2;
/// RFC 9173 parameter id of the AES-wrapped key (unsupported by this profile).
pub const BCB_PARAM_WRAPPED_KEY: u64 = 3;
/// RFC 9173 parameter id of the AAD scope flags.
pub const BCB_PARAM_AAD_SCOPE_FLAGS: u64 = 4;
/// RFC 9173 result id of the authentication tag.
pub const BCB_RESULT_AUTH_TAG: u64 = 1;
/// AAD scope: only the target's data is authenticated.
pub const AAD_SCOPE_PAYLOAD_ONLY: u64 = 0x00;
/// AAD scope: the canonical primary block is prepended to the AAD.
pub const AAD_SCOPE_PRIMARY_BLOCK: u64 = 0x01;
/// RFC 9173 requires a 128-bit tag for every `BCB-AES-GCM` variant.
pub const AUTH_TAG_LEN: usize = 16;
/// IV length used by this profile (the RFC 9173 recommended 12 bytes).
pub const IV_LEN: usize = 12;
/// Largest BCB canonical block emitted by [`crate::bpsec::bcb::BcbSigner`].
pub const MAX_BCB_BLOCK_LEN: usize = 128;
/// Largest AAD assembled by this profile (scope flags plus primary block).
pub const MAX_AAD_LEN: usize = 256;

/// AES variant selected by the RFC 9173 AES Variant parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AesVariant {
    /// `A128GCM`, parameter value 1.
    A128Gcm,
    /// `A256GCM`, parameter value 3 (the RFC 9173 default).
    A256Gcm,
}

impl AesVariant {
    /// Returns the RFC 9173 parameter value.
    pub const fn code(self) -> u64 {
        match self {
            Self::A128Gcm => 1,
            Self::A256Gcm => 3,
        }
    }

    /// Decodes an RFC 9173 AES Variant parameter value.
    pub const fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::A128Gcm),
            3 => Some(Self::A256Gcm),
            _ => None,
        }
    }

    /// Returns the required symmetric key length in bytes.
    pub const fn key_len(self) -> usize {
        match self {
            Self::A128Gcm => 16,
            Self::A256Gcm => 32,
        }
    }
}

/// Content-encrypting key provisioned by local BPSec policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BcbKey {
    /// 128-bit AES key (`A128GCM`).
    A128([u8; 16]),
    /// 256-bit AES key (`A256GCM`).
    A256([u8; 32]),
}

impl BcbKey {
    /// Returns the AES variant implied by the key length.
    pub const fn variant(self) -> AesVariant {
        match self {
            Self::A128(_) => AesVariant::A128Gcm,
            Self::A256(_) => AesVariant::A256Gcm,
        }
    }
}

/// Returns `(offset, length)` of the payload *data* (excluding its CBOR byte
/// string header) inside `raw`.
fn payload_data_range(raw: &[u8], primary_len: usize) -> DtnResult<(usize, usize)> {
    let (block_start, data) = find_payload_block(raw, primary_len)?;
    let (_, used) = crate::parser::extension_blocks::parse_canonical_block(
        raw.get(block_start..).ok_or(DtnError::Truncated)?,
    )
    .map_err(|_| DtnError::InvalidBcb)?;
    let start = block_start
        .checked_add(used)
        .and_then(|end| end.checked_sub(data.len()))
        .ok_or(DtnError::LengthOverflow)?;
    Ok((start, data.len()))
}

/// Builds the RFC 9173 section 4.7.2 AAD: scope flags followed, when flag 0 is
/// set, by the canonical primary block.
fn build_aad(scope: u64, primary: &[u8], out: &mut [u8; MAX_AAD_LEN]) -> DtnResult<usize> {
    let mut off = 0usize;
    put_uint(out, &mut off, scope)?;
    if scope & AAD_SCOPE_PRIMARY_BLOCK != 0 {
        let end = off.checked_add(primary.len()).ok_or(DtnError::LengthOverflow)?;
        out.get_mut(off..end)
            .ok_or(DtnError::BufferTooSmall)?
            .copy_from_slice(primary);
        off = end;
    }
    Ok(off)
}

/// AES-GCM primitive shared by the signer and verifier.
///
/// `decrypt` selects the detached decryption direction; the same AAD must be
/// supplied in both. A tag mismatch maps to [`DtnError::BcbDecryptionFailed`].
fn crypt_in_place(
    key: &BcbKey,
    iv: &[u8; IV_LEN],
    aad: &[u8],
    buffer: &mut [u8],
    tag: &mut [u8; AUTH_TAG_LEN],
    decrypt: bool,
) -> DtnResult<()> {
    let nonce = Nonce::from_slice(iv);
    match key {
        BcbKey::A128(bytes) => {
            let cipher = Aes128Gcm::new_from_slice(bytes).map_err(|_| DtnError::InvalidBcb)?;
            if decrypt {
                let expected = Tag::from_slice(tag);
                cipher
                    .decrypt_in_place_detached(nonce, aad, buffer, expected)
                    .map_err(|_| DtnError::BcbDecryptionFailed)?;
            } else {
                let produced = cipher
                    .encrypt_in_place_detached(nonce, aad, buffer)
                    .map_err(|_| DtnError::InvalidBcb)?;
                tag.copy_from_slice(produced.as_slice());
            }
        }
        BcbKey::A256(bytes) => {
            let cipher = Aes256Gcm::new_from_slice(bytes).map_err(|_| DtnError::InvalidBcb)?;
            if decrypt {
                let expected = Tag::from_slice(tag);
                cipher
                    .decrypt_in_place_detached(nonce, aad, buffer, expected)
                    .map_err(|_| DtnError::BcbDecryptionFailed)?;
            } else {
                let produced = cipher
                    .encrypt_in_place_detached(nonce, aad, buffer)
                    .map_err(|_| DtnError::InvalidBcb)?;
                tag.copy_from_slice(produced.as_slice());
            }
        }
    }
    Ok(())
}

/// Encodes the RFC 9172 Abstract Security Block of a BCB into `out`.
fn encode_asb(
    iv: &[u8; IV_LEN],
    variant: AesVariant,
    scope: u64,
    tag: &[u8; AUTH_TAG_LEN],
    out: &mut [u8; MAX_BCB_BLOCK_LEN],
) -> DtnResult<usize> {
    let mut off = 0usize;
    put_raw(out, &mut off, 0x86)?; // ASB: 6-element array
    put_raw(out, &mut off, 0x81)?; // targets
    put_uint(out, &mut off, 1)?; // payload block number
    put_uint(out, &mut off, SECURITY_CONTEXT_BCB_AES_GCM)?;
    put_uint(out, &mut off, 0x01)?; // security context parameters present
    put_raw(out, &mut off, 0x82)?; // security source: dtn:none
    put_uint(out, &mut off, 1)?;
    put_raw(out, &mut off, 0xf6)?;
    put_raw(out, &mut off, 0x83)?; // three parameters (IV, variant, AAD scope)
    put_raw(out, &mut off, 0x82)?;
    put_uint(out, &mut off, BCB_PARAM_IV)?;
    put_byte_string_header(out, &mut off, IV_LEN)?;
    let end = off.checked_add(IV_LEN).ok_or(DtnError::LengthOverflow)?;
    out.get_mut(off..end).ok_or(DtnError::BufferTooSmall)?.copy_from_slice(iv);
    off = end;
    put_raw(out, &mut off, 0x82)?;
    put_uint(out, &mut off, BCB_PARAM_AES_VARIANT)?;
    put_uint(out, &mut off, variant.code())?;
    put_raw(out, &mut off, 0x82)?;
    put_uint(out, &mut off, BCB_PARAM_AAD_SCOPE_FLAGS)?;
    put_uint(out, &mut off, scope)?;
    put_raw(out, &mut off, 0x81)?; // results for target 1
    put_raw(out, &mut off, 0x81)?;
    put_raw(out, &mut off, 0x82)?;
    put_uint(out, &mut off, BCB_RESULT_AUTH_TAG)?;
    put_byte_string_header(out, &mut off, AUTH_TAG_LEN)?;
    let end = off.checked_add(AUTH_TAG_LEN).ok_or(DtnError::LengthOverflow)?;
    out.get_mut(off..end).ok_or(DtnError::BufferTooSmall)?.copy_from_slice(tag);
    Ok(end)
}

/// Encodes the BCB canonical extension block (type 12) into `out`.
fn encode_bcb_block(
    iv: &[u8; IV_LEN],
    variant: AesVariant,
    scope: u64,
    tag: &[u8; AUTH_TAG_LEN],
    out: &mut [u8; MAX_BCB_BLOCK_LEN],
) -> DtnResult<usize> {
    let mut asb = [0u8; MAX_BCB_BLOCK_LEN];
    let asb_len = encode_asb(iv, variant, scope, tag, &mut asb)?;
    let mut off = 0usize;
    out.get_mut(off..off + 5)
        .ok_or(DtnError::BufferTooSmall)?
        .copy_from_slice(&[
            0x85,
            BCB_BLOCK_TYPE as u8,
            BCB_BLOCK_NUMBER as u8,
            0, // block processing control flags
            0, // CRC type 0
        ]);
    off += 5;
    put_byte_string_header(out, &mut off, asb_len)?;
    let end = off.checked_add(asb_len).ok_or(DtnError::LengthOverflow)?;
    out.get_mut(off..end)
        .ok_or(DtnError::BufferTooSmall)?
        .copy_from_slice(&asb[..asb_len]);
    Ok(end)
}

/// Parsed BCB security parameters and result.
#[derive(Debug, Clone, Copy)]
struct ParsedBcb<'a> {
    iv: &'a [u8],
    variant: AesVariant,
    scope: u64,
    tag: &'a [u8],
}

/// Parses the BCB Abstract Security Block, rejecting anything outside the
/// documented profile instead of silently ignoring unsupported parameters.
fn parse_asb(data: &[u8]) -> DtnResult<ParsedBcb<'_>> {
    let mut off = 0usize;
    if take_array(data, &mut off)? != 6 {
        return Err(DtnError::InvalidBcb);
    }
    if take_array(data, &mut off)? != 1 || take_uint(data, &mut off)? != 1 {
        return Err(DtnError::InvalidBcb);
    }
    if take_uint(data, &mut off)? != SECURITY_CONTEXT_BCB_AES_GCM {
        return Err(DtnError::InvalidBcb);
    }
    if take_uint(data, &mut off)? & 0x01 == 0 {
        return Err(DtnError::InvalidBcb);
    }
    if take_array(data, &mut off)? != 2 {
        return Err(DtnError::InvalidBcb);
    }
    if take_uint(data, &mut off)? != 1
        || data.get(off).copied().ok_or(DtnError::InvalidBcb)? != 0xf6
    {
        return Err(DtnError::InvalidBcb);
    }
    off = off.checked_add(1).ok_or(DtnError::LengthOverflow)?;
    if take_array(data, &mut off)? != 3 {
        return Err(DtnError::InvalidBcb);
    }
    let mut iv = None;
    let mut variant = None;
    let mut scope = None;
    for _ in 0..3 {
        if take_array(data, &mut off)? != 2 {
            return Err(DtnError::InvalidBcb);
        }
        let id = take_uint(data, &mut off)?;
        match id {
            BCB_PARAM_IV => {
                let value = take_byte_string(data, &mut off)?;
                if value.len() != IV_LEN {
                    return Err(DtnError::InvalidBcb);
                }
                iv = Some(value);
            }
            BCB_PARAM_AES_VARIANT => {
                variant = AesVariant::from_code(take_uint(data, &mut off)?);
            }
            BCB_PARAM_AAD_SCOPE_FLAGS => {
                let value = take_uint(data, &mut off)?;
                if value > 0x07 || value & !AAD_SCOPE_PRIMARY_BLOCK != 0 {
                    return Err(DtnError::InvalidBcb);
                }
                scope = Some(value);
            }
            // RFC 9173 wrapped keys need a KEK and AES-KW, neither of which is
            // part of this profile. Reject instead of using the wrong key.
            _ => return Err(DtnError::InvalidBcb),
        }
    }
    if take_array(data, &mut off)? != 1 || take_array(data, &mut off)? != 1 {
        return Err(DtnError::InvalidBcb);
    }
    if take_array(data, &mut off)? != 2 || take_uint(data, &mut off)? != BCB_RESULT_AUTH_TAG {
        return Err(DtnError::InvalidBcb);
    }
    let tag = take_byte_string(data, &mut off)?;
    if tag.len() != AUTH_TAG_LEN || off != data.len() {
        return Err(DtnError::InvalidBcb);
    }
    let (Some(iv), Some(variant), Some(scope)) = (iv, variant, scope) else {
        return Err(DtnError::InvalidBcb);
    };
    Ok(ParsedBcb { iv, variant, scope, tag })
}

/// Encrypts the payload of a BPv7 bundle and inserts a BCB.
pub struct BcbSigner {
    key: BcbKey,
    iv: [u8; IV_LEN],
    scope: u64,
}

impl BcbSigner {
    /// Creates a signer. `scope` must be [`AAD_SCOPE_PAYLOAD_ONLY`] or
    /// [`AAD_SCOPE_PRIMARY_BLOCK`].
    pub const fn new(key: BcbKey, iv: [u8; IV_LEN], scope: u64) -> Self {
        Self { key, iv, scope }
    }

    /// Writes `bundle` with encrypted payload and a BCB into `output`.
    ///
    /// `output` must not alias `bundle`. Returns the number of bytes written.
    /// The caller must guarantee the IV is never reused with the same key.
    pub fn attach(&self, bundle: &[u8], output: &mut [u8]) -> DtnResult<usize> {
        if self.scope & !AAD_SCOPE_PRIMARY_BLOCK != 0 {
            return Err(DtnError::InvalidBcb);
        }
        let header = parse_primary_block(bundle)?;
        let (payload_offset, _) = find_payload_block(bundle, header.raw.len())?;
        let (_, payload_data_len) = payload_data_range(bundle, header.raw.len())?;
        // The tag and ASB have fixed length, so the exact output size is known
        // before touching the buffer.
        let probe_tag = [0u8; AUTH_TAG_LEN];
        let mut probe = [0u8; MAX_BCB_BLOCK_LEN];
        let block_len = encode_bcb_block(
            &self.iv,
            self.key.variant(),
            self.scope,
            &probe_tag,
            &mut probe,
        )?;
        let total = bundle.len().checked_add(block_len).ok_or(DtnError::LengthOverflow)?;
        if output.len() < total {
            return Err(DtnError::BufferTooSmall);
        }
        output[..bundle.len()].copy_from_slice(bundle);

        let mut aad = [0u8; MAX_AAD_LEN];
        let aad_len = build_aad(self.scope, header.raw, &mut aad)?;
        let mut tag = [0u8; AUTH_TAG_LEN];
        // Recompute from the copied bundle so the offset is relative to output.
        let data_offset = {
            let out_header = parse_primary_block(&output[..bundle.len()])?;
            payload_data_range(&output[..bundle.len()], out_header.raw.len())?.0
        };
        crypt_in_place(
            &self.key,
            &self.iv,
            &aad[..aad_len],
            &mut output[data_offset..data_offset + payload_data_len],
            &mut tag,
            false,
        )?;

        let mut block = [0u8; MAX_BCB_BLOCK_LEN];
        let actual_len = encode_bcb_block(
            &self.iv,
            self.key.variant(),
            self.scope,
            &tag,
            &mut block,
        )?;
        debug_assert_eq!(actual_len, block_len);
        output.copy_within(payload_offset..bundle.len(), payload_offset + block_len);
        output[payload_offset..payload_offset + block_len].copy_from_slice(&block[..actual_len]);
        Ok(total)
    }
}

/// Verifies and decrypts the BCB of a received bundle into a caller-owned
/// buffer. The bundle itself is not modified; only `output` receives plaintext.
pub struct BcbVerifier {
    key: BcbKey,
    require_bcb: bool,
}

impl BcbVerifier {
    /// Creates a verifier that rejects bundles without a BCB.
    pub const fn required(key: BcbKey) -> Self {
        Self { key, require_bcb: true }
    }

    /// Creates a verifier that accepts plaintext bundles but always checks a
    /// BCB when one is present.
    pub const fn opportunistic(key: BcbKey) -> Self {
        Self { key, require_bcb: false }
    }

    /// Decrypts the BCB-protected payload into `output` and returns its length.
    pub fn decrypt(&self, raw: &[u8], output: &mut [u8]) -> DtnResult<usize> {
        let header = parse_primary_block(raw)?;
        let mut cursor = header.raw.len();
        let mut bcb_data: Option<&[u8]> = None;
        while cursor < raw.len() {
            if raw[cursor] == 0xff {
                break;
            }
            let (block, used) =
                crate::parser::extension_blocks::parse_canonical_block(
                    raw.get(cursor..).ok_or(DtnError::Truncated)?,
                )
                .map_err(|_| DtnError::InvalidBcb)?;
            cursor = cursor.checked_add(used).ok_or(DtnError::LengthOverflow)?;
            if block.block_type
                == crate::parser::extension_blocks::BlockType::Unknown(BCB_BLOCK_TYPE)
            {
                if bcb_data.is_some() {
                    return Err(DtnError::InvalidBcb);
                }
                bcb_data = Some(block.data_slice);
            }
        }
        let Some(data) = bcb_data else {
            return if self.require_bcb {
                Err(DtnError::MissingBcb)
            } else {
                let (offset, len) = payload_data_range(raw, header.raw.len())?;
                if output.len() < len {
                    return Err(DtnError::BufferTooSmall);
                }
                output[..len].copy_from_slice(&raw[offset..offset + len]);
                return Ok(len);
            };
        };
        let parsed = parse_asb(data)?;
        if parsed.variant != self.key.variant() {
            return Err(DtnError::InvalidBcb);
        }
        let (ciphertext_offset, ciphertext_len) = payload_data_range(raw, header.raw.len())?;
        if output.len() < ciphertext_len {
            return Err(DtnError::BufferTooSmall);
        }
        output[..ciphertext_len].copy_from_slice(&raw[ciphertext_offset..ciphertext_offset + ciphertext_len]);
        let mut iv = [0u8; IV_LEN];
        iv.copy_from_slice(parsed.iv);
        let mut tag = [0u8; AUTH_TAG_LEN];
        tag.copy_from_slice(parsed.tag);
        let mut aad = [0u8; MAX_AAD_LEN];
        let aad_len = build_aad(parsed.scope, header.raw, &mut aad)?;
        crypt_in_place(
            &self.key,
            &iv,
            &aad[..aad_len],
            &mut output[..ciphertext_len],
            &mut tag,
            true,
        )?;
        Ok(ciphertext_len)
    }
}

/// Verifies the BIB over the *ciphertext* and then decrypts the BCB.
///
/// This is the acceptor half of the profile documented at the top of the
/// module: the source applies BCB first and BIB second, so the verifier must
/// check the integrity result before attempting AEAD decryption.
#[cfg(feature = "bpsec")]
pub fn verify_bib_then_decrypt(
    raw: &[u8],
    bib: Option<&super::BibVerifier>,
    bcb: &BcbVerifier,
    plaintext: &mut [u8],
) -> DtnResult<usize> {
    let header = parse_primary_block(raw)?;
    if let Some(verifier) = bib {
        let (_, ciphertext) = find_payload_block(raw, header.raw.len())?;
        verifier.verify(raw, &header, ciphertext)?;
    }
    bcb.decrypt(raw, plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 9173 Appendix A.2: A128GCM, IV h'5477656c7665313231323132',
    /// key h'71776572747975696f70617364666768', AAD h'00'.
    #[test]
    fn rfc9173_appendix_a2_known_answer_vector() {
        let key_hex = b"71776572747975696f70617364666768";
        let iv_hex = b"5477656c7665313231323132";
        let plaintext = b"Ready to generate a 32-byte payload";
        let expected_ct = b"3a09c1e63fe23a7f66a59c7303837241e070b02619fc59c5214a22f08cd70795e73e9a";
        let expected_tag = b"efa4b5ac0108e3816c5606479801bc04";

        let key: [u8; 16] = hex_decode(key_hex);
        let iv: [u8; IV_LEN] = hex_decode(iv_hex);

        let mut buffer = *plaintext;
        let mut tag = [0u8; AUTH_TAG_LEN];
        crypt_in_place(&BcbKey::A128(key), &iv, &[0x00], &mut buffer, &mut tag, false).unwrap();
        assert_eq!(&hex_encode(&buffer)[..expected_ct.len()], expected_ct);
        assert_eq!(&hex_encode(&tag)[..expected_tag.len()], expected_tag);

        crypt_in_place(&BcbKey::A128(key), &iv, &[0x00], &mut buffer, &mut tag, true).unwrap();
        assert_eq!(&buffer, plaintext);
    }

    #[test]
    fn attach_decrypt_roundtrip_and_tamper_detection() {
        let bundle = [
            0x9f, 0x88, 0x07, 0x00, 0x00,
            0x82, 0x01, 0x00, 0x82, 0x01, 0x00, 0x82, 0x01, 0x00,
            0x82, 0x00, 0x01, 0x19, 0xea, 0x60,
            0x85, 0x01, 0x01, 0x00, 0x00, 0x45, b'h', b'e', b'l', b'l', b'o', 0xff,
        ];
        let key = BcbKey::A256([0x42; 32]);
        let mut encrypted = [0u8; 160];
        let len = BcbSigner::new(key, [0x11; 12], AAD_SCOPE_PRIMARY_BLOCK)
            .attach(&bundle, &mut encrypted)
            .unwrap();
        assert!(encrypted[..len].windows(2).any(|w| w == [0x85, 0x0c]));
        let mut plaintext = [0u8; 64];
        let plain_len = BcbVerifier::required(key)
            .decrypt(&encrypted[..len], &mut plaintext)
            .unwrap();
        assert_eq!(&plaintext[..plain_len], b"hello");

        let mut tampered = encrypted;
        // Flip a ciphertext byte after the BCB, before the final break.
        tampered[len - 2] ^= 0x01;
        assert_eq!(
            BcbVerifier::required(key).decrypt(&tampered[..len], &mut plaintext),
            Err(DtnError::BcbDecryptionFailed)
        );
        assert_eq!(
            BcbVerifier::required(BcbKey::A256([0x43; 32])).decrypt(&encrypted[..len], &mut plaintext),
            Err(DtnError::BcbDecryptionFailed)
        );
    }

    #[test]
    fn tampered_aad_scope_fails_authentication() {
        let bundle = [
            0x9f, 0x88, 0x07, 0x00, 0x00,
            0x82, 0x01, 0x00, 0x82, 0x01, 0x00, 0x82, 0x01, 0x00,
            0x82, 0x00, 0x01, 0x19, 0xea, 0x60,
            0x85, 0x01, 0x01, 0x00, 0x00, 0x41, 0x58, 0xff,
        ];
        let key = BcbKey::A128([0x5a; 16]);
        let mut encrypted = [0u8; 128];
        let len = BcbSigner::new(key, [0x22; 12], AAD_SCOPE_PAYLOAD_ONLY)
            .attach(&bundle, &mut encrypted)
            .unwrap();
        let mut plaintext = [0u8; 64];
        assert_eq!(
            BcbVerifier::required(key).decrypt(&encrypted[..len], &mut plaintext).unwrap(),
            1
        );

        // Change the AAD scope parameter [4, 0] to [4, 1]: the tag was created
        // over a different AAD, so decryption must fail.
        let pos = encrypted[..len]
            .windows(3)
            .position(|w| w == [0x82, 0x04, 0x00])
            .expect("AAD scope parameter must be present");
        encrypted[pos + 2] = AAD_SCOPE_PRIMARY_BLOCK as u8;
        assert_eq!(
            BcbVerifier::required(key).decrypt(&encrypted[..len], &mut plaintext),
            Err(DtnError::BcbDecryptionFailed)
        );
    }

    fn hex_decode<const N: usize>(input: &[u8]) -> [u8; N] {
        let mut out = [0u8; N];
        for (i, chunk) in input.chunks_exact(2).enumerate() {
            out[i] = (hex_nibble(chunk[0]) << 4) | hex_nibble(chunk[1]);
        }
        out
    }

    fn hex_nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => 0,
        }
    }

    fn hex_encode(input: &[u8]) -> [u8; 96] {
        let mut out = [0u8; 96];
        debug_assert!(input.len() * 2 <= out.len());
        for (i, byte) in input.iter().enumerate() {
            let hi = byte >> 4;
            let lo = byte & 0x0f;
            out[i * 2] = if hi < 10 { b'0' + hi } else { b'a' + hi - 10 };
            out[i * 2 + 1] = if lo < 10 { b'0' + lo } else { b'a' + lo - 10 };
        }
        out
    }
}
