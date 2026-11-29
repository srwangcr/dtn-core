//! BPv7 fragment reassembly with deterministic, allocation-free state
//! (RFC 9171 sections 5.8 and 5.9).
//!
//! [`crate::processor::fragmentation::ReassemblySlot`] owns two fixed-size arrays: the ADU buffer and a small
//! table of received byte ranges. The range table makes duplicate, partially
//! overlapping and out-of-order fragments explicit instead of silently
//! inflating `bytes_received`, which was the original cause of premature
//! "reassembly complete" decisions.
//!
//! ```
//! use dtn_core::processor::fragmentation::ReassemblySlot;
//! let mut slot = ReassemblySlot::<64>::new();
//! assert!(!slot.insert_fragment(5, 10, b"world").unwrap());
//! assert!(slot.insert_fragment(0, 10, b"hello").unwrap());
//! assert_eq!(&slot.payload_buffer[..10], b"helloworld");
//! ```

use crate::error::{DtnError, DtnResult};

/// Header describing a BPv7 fragment (used by callers of the slot).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BundleFragmentHeader {
    /// Whether bundle processing flag bit 0 (fragment) is set.
    pub is_fragment: bool,
    /// Byte offset of this fragment inside the original ADU.
    pub fragment_offset: u64,
    /// Total length of the original ADU.
    pub total_app_data_len: u64,
}

/// Static reassembly slot for one fragmented ADU.
///
/// * `BUF_SIZE` bounds the reconstructed ADU in bytes.
/// * `MAX_FRAGMENTS` bounds the number of disjoint received ranges. It has a
///   conservative default of 16, keeping SRAM usage low on ESP32/RISC-V nodes.
///
/// All arithmetic that combines wire values with buffer indices is checked;
/// on 32-bit targets a `u64` offset from the wire cannot wrap into range.
pub struct ReassemblySlot<const BUF_SIZE: usize, const MAX_FRAGMENTS: usize = 16> {
    /// Reconstructed application data unit.
    pub payload_buffer: [u8; BUF_SIZE],
    /// Number of distinct payload bytes received so far.
    pub bytes_received: usize,
    /// Declared length of the original ADU.
    pub total_expected_len: u64,
    /// Whether this slot currently tracks a bundle.
    pub active: bool,
    ranges: [(usize, usize); MAX_FRAGMENTS],
    range_count: usize,
}

impl<const BUF_SIZE: usize, const MAX_FRAGMENTS: usize> ReassemblySlot<BUF_SIZE, MAX_FRAGMENTS> {
    /// Creates an empty slot (usable in `const` contexts).
    pub const fn new() -> Self {
        Self {
            payload_buffer: [0u8; BUF_SIZE],
            bytes_received: 0,
            total_expected_len: 0,
            active: false,
            ranges: [(0, 0); MAX_FRAGMENTS],
            range_count: 0,
        }
    }

    /// Clears all state so the slot can be reused for another bundle.
    pub fn reset(&mut self) {
        self.bytes_received = 0;
        self.total_expected_len = 0;
        self.active = false;
        self.range_count = 0;
    }

    /// Returns `true` once every byte of the declared ADU has been received.
    pub fn is_complete(&self) -> bool {
        self.active
            && self.bytes_received == usize::try_from(self.total_expected_len).unwrap_or(usize::MAX)
    }

    /// Returns the number of disjoint ranges currently tracked.
    pub fn fragment_count(&self) -> usize {
        self.range_count
    }

    /// Inserts a fragment at `offset` into the ADU of `total_len` bytes.
    ///
    /// Returns `Ok(true)` only when the last missing byte is filled. Exact
    /// duplicates return `Ok(false)` without changing state; partial overlaps
    /// are rejected with [`DtnError::OverlappingFragment`]. Fragments may
    /// arrive in any order.
    pub fn insert_fragment(
        &mut self,
        offset: u64,
        total_len: u64,
        fragment_data: &[u8],
    ) -> DtnResult<bool> {
        let total = usize::try_from(total_len).map_err(|_| DtnError::LengthOverflow)?;
        if self.is_complete() {
            return Err(DtnError::AlreadyComplete);
        }
        if self.active && total_len != self.total_expected_len {
            return Err(DtnError::LengthMismatch);
        }
        if total == 0 || total > BUF_SIZE {
            return Err(DtnError::FragmentOutOfRange);
        }
        let offset = usize::try_from(offset).map_err(|_| DtnError::LengthOverflow)?;
        let end = offset
            .checked_add(fragment_data.len())
            .ok_or(DtnError::LengthOverflow)?;
        if end > total {
            return Err(DtnError::FragmentOutOfRange);
        }
        if !self.active {
            // Only commit state after every check has passed: a rejected
            // fragment must never partially initialise the slot.
            self.total_expected_len = total_len;
            self.active = true;
        }

        if fragment_data.is_empty() {
            return Ok(self.is_complete());
        }

        for &(start, stop) in self.ranges.iter().take(self.range_count) {
            if (offset, end) == (start, stop) {
                return Ok(self.is_complete());
            }
            if offset < stop && start < end {
                return Err(DtnError::OverlappingFragment);
            }
        }
        if self.range_count >= MAX_FRAGMENTS {
            return Err(DtnError::FragmentTableFull);
        }

        self.payload_buffer[offset..end].copy_from_slice(fragment_data);
        self.ranges[self.range_count] = (offset, end);
        self.range_count += 1;
        self.bytes_received = self
            .bytes_received
            .checked_add(fragment_data.len())
            .ok_or(DtnError::LengthOverflow)?;
        Ok(self.is_complete())
    }
}

impl<const BUF_SIZE: usize, const MAX_FRAGMENTS: usize> Default
    for ReassemblySlot<BUF_SIZE, MAX_FRAGMENTS>
{
    fn default() -> Self {
        Self::new()
    }
}

/// Identity of one application data unit split into BPv7 fragments.
///
/// The tuple is taken from the RFC 9171 primary block (source, creation time,
/// creation sequence and total ADU length), so fragments from different bundles
/// never share a reassembly slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AduKey {
    /// Source node number, or `0` when the source is not an `ipn` EID.
    pub source_node: u64,
    /// Creation timestamp in DTN milliseconds.
    pub creation_ts: u64,
    /// Creation timestamp sequence number.
    pub creation_seq: u64,
    /// Total length of the reconstructed ADU.
    pub total_len: u64,
}

/// Result of feeding one fragment bundle into [`AduReassembler`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AduStatus {
    /// More fragments are needed; reports progress for the selected slot.
    Incomplete {
        /// Index of the slot tracking this ADU.
        slot: usize,
        /// Number of distinct ADU bytes received so far.
        covered: usize,
        /// Total ADU length declared by the primary block.
        total: usize,
    },
    /// Every byte of the ADU has arrived and can be taken from `slot`.
    Complete {
        /// Index of the completed slot.
        slot: usize,
    },
}

/// Appends `range` to a sorted, disjoint range table, coalescing overlaps.
fn push_range<const N: usize>(
    merged: &mut [(usize, usize); N],
    len: &mut usize,
    range: (usize, usize),
) -> DtnResult<()> {
    if range.0 == range.1 {
        return Ok(());
    }
    if *len > 0 && range.0 <= merged[*len - 1].1 {
        if range.1 > merged[*len - 1].1 {
            merged[*len - 1].1 = range.1;
        }
        return Ok(());
    }
    if *len >= N {
        return Err(DtnError::FragmentTableFull);
    }
    merged[*len] = range;
    *len += 1;
    Ok(())
}

/// End-to-end reassembly slot that accepts arbitrarily ordered and partially
/// overlapping fragments.
///
/// Unlike [`ReassemblySlot`], which intentionally rejects any overlap to keep
/// its bookkeeping trivial, this slot merges ranges. It is the type used by
/// [`AduReassembler`] for real BPv7 fragments: DTN links legitimately replay
/// overlapping fragments, and rejecting them would stall the ADU forever.
#[derive(Debug, Clone, Copy)]
pub struct AduReassemblySlot<const BUF_SIZE: usize, const MAX_RANGES: usize = 16> {
    key: AduKey,
    buffer: [u8; BUF_SIZE],
    ranges: [(usize, usize); MAX_RANGES],
    count: usize,
    covered: usize,
    active: bool,
}

impl<const BUF_SIZE: usize, const MAX_RANGES: usize> AduReassemblySlot<BUF_SIZE, MAX_RANGES> {
    /// Creates an empty slot in a `const` context.
    pub const fn new() -> Self {
        Self {
            key: AduKey { source_node: 0, creation_ts: 0, creation_seq: 0, total_len: 0 },
            buffer: [0u8; BUF_SIZE],
            ranges: [(0, 0); MAX_RANGES],
            count: 0,
            covered: 0,
            active: false,
        }
    }

    /// Returns `true` while this slot tracks an ADU.
    pub const fn is_active(&self) -> bool {
        self.active
    }

    /// Returns the identity of the tracked ADU.
    pub const fn key(&self) -> AduKey {
        self.key
    }

    /// Returns `true` once every declared ADU byte has been received.
    pub const fn is_complete(&self) -> bool {
        self.active && self.covered == self.key.total_len as usize
    }

    /// Returns the number of distinct (merged) ranges tracked.
    pub const fn range_count(&self) -> usize {
        self.count
    }

    /// Returns the number of distinct ADU bytes received.
    pub const fn covered_bytes(&self) -> usize {
        self.covered
    }

    /// Inserts one fragment, merging it with any overlapping ranges.
    ///
    /// Returns `Ok(true)` when the ADU becomes complete. A fragment belonging
    /// to a different [`AduKey`] is rejected without changing state.
    pub fn insert(&mut self, key: AduKey, offset: u64, data: &[u8]) -> DtnResult<bool> {
        let total = usize::try_from(key.total_len).map_err(|_| DtnError::LengthOverflow)?;
        if total == 0 || total > BUF_SIZE {
            return Err(DtnError::FragmentOutOfRange);
        }
        if self.active && self.key != key {
            return Err(DtnError::LengthMismatch);
        }
        if self.is_complete() {
            return Err(DtnError::AlreadyComplete);
        }
        let offset = usize::try_from(offset).map_err(|_| DtnError::LengthOverflow)?;
        let end = offset.checked_add(data.len()).ok_or(DtnError::LengthOverflow)?;
        if end > total {
            return Err(DtnError::FragmentOutOfRange);
        }

        // Merge into a temporary table first: a rejected fragment must not
        // consume a range slot or change `covered`. Existing ranges are kept
        // sorted and disjoint, so a single forward pass is sufficient.
        let mut merged = [(0usize, 0usize); MAX_RANGES];
        let mut merged_len = 0usize;
        let mut inserted = false;
        for i in 0..self.count {
            let existing = self.ranges[i];
            if !inserted && existing.0 > offset {
                push_range(&mut merged, &mut merged_len, (offset, end))?;
                inserted = true;
            }
            push_range(&mut merged, &mut merged_len, existing)?;
        }
        if !inserted {
            push_range(&mut merged, &mut merged_len, (offset, end))?;
        }

        if !self.active {
            self.key = key;
            self.active = true;
        }
        self.buffer[offset..end].copy_from_slice(data);
        self.ranges[..merged_len].copy_from_slice(&merged[..merged_len]);
        self.count = merged_len;
        self.covered = merged[..merged_len].iter().map(|&(a, b)| b - a).sum();
        Ok(self.is_complete())
    }

    /// Copies the completed ADU into `out` and releases the slot.
    pub fn take(&mut self, out: &mut [u8]) -> DtnResult<usize> {
        if !self.is_complete() {
            return Err(DtnError::ReassemblyIncomplete);
        }
        let len = self.key.total_len as usize;
        if out.len() < len {
            return Err(DtnError::BufferTooSmall);
        }
        out[..len].copy_from_slice(&self.buffer[..len]);
        *self = Self::new();
        Ok(len)
    }
}

impl<const BUF_SIZE: usize, const MAX_RANGES: usize> Default
    for AduReassemblySlot<BUF_SIZE, MAX_RANGES>
{
    fn default() -> Self {
        Self::new()
    }
}

/// Fixed table of ADU reassembly slots fed by complete BPv7 fragment bundles.
#[derive(Debug, Clone, Copy)]
pub struct AduReassembler<const SLOTS: usize, const BUF_SIZE: usize, const MAX_RANGES: usize = 16> {
    slots: [AduReassemblySlot<BUF_SIZE, MAX_RANGES>; SLOTS],
}

impl<const SLOTS: usize, const BUF_SIZE: usize, const MAX_RANGES: usize>
    AduReassembler<SLOTS, BUF_SIZE, MAX_RANGES>
{
    /// Creates an empty table in a `const` context.
    pub const fn new() -> Self {
        Self { slots: [AduReassemblySlot::new(); SLOTS] }
    }

    /// Ingests one validated BPv7 fragment bundle.
    ///
    /// The caller must pass a bundle that already passed RFC 9171 validation;
    /// `current_ts` is the local DTN time used for that check.
    pub fn ingest_bundle(&mut self, raw: &[u8], current_ts: u64) -> DtnResult<AduStatus> {
        use crate::processor::state_machine::{BundleProcessor, ProcessStatus};

        let processed = BundleProcessor::process_bundle(raw, current_ts, None);
        if processed.status != ProcessStatus::Accepted {
            return Err(DtnError::InvalidLength);
        }
        let header = processed.primary_header.ok_or(DtnError::InvalidLength)?;
        if !header.is_fragment() {
            return Err(DtnError::InvalidLength);
        }
        let payload = processed.payload.ok_or(DtnError::InvalidLength)?;
        let total_len = header.total_app_data_len.ok_or(DtnError::InvalidLength)?;
        let key = AduKey {
            source_node: header.source_node_id.unwrap_or(0),
            creation_ts: header.creation_ts_sec.unwrap_or(0),
            creation_seq: header.creation_seq.unwrap_or(0),
            total_len,
        };

        self.ingest_payload(key, header.fragment_offset.unwrap_or(0), payload)
    }

    /// Feeds already-decrypted fragment payload into the ADU table.
    ///
    /// `key` must come from a validated primary block, `offset` is the fragment
    /// offset and `data` is the (plaintext) application-data slice. Unlike
    /// [`Self::ingest_bundle`], this entry point does not parse a bundle, so an
    /// acceptor applying BPSec BCB can decrypt first and then reassemble
    /// plaintext without ever exposing ciphertext to the application.
    pub fn ingest_payload(&mut self, key: AduKey, offset: u64, data: &[u8]) -> DtnResult<AduStatus> {
        let mut index = None;
        for (i, slot) in self.slots.iter().enumerate() {
            if slot.is_active() && slot.key() == key {
                index = Some(i);
                break;
            }
        }
        let index = match index {
            Some(i) => i,
            None => {
                let free = self
                    .slots
                    .iter()
                    .position(|slot| !slot.is_active())
                    .ok_or(DtnError::FragmentTableFull)?;
                self.slots[free] = AduReassemblySlot::new();
                free
            }
        };
        let slot = &mut self.slots[index];
        let complete = slot.insert(key, offset, data)?;
        if complete {
            Ok(AduStatus::Complete { slot: index })
        } else {
            Ok(AduStatus::Incomplete {
                slot: index,
                covered: slot.covered_bytes(),
                total: key.total_len as usize,
            })
        }
    }

    /// Copies the ADU held in `slot` to `out` and clears the slot.
    pub fn take(&mut self, slot: usize, out: &mut [u8]) -> DtnResult<usize> {
        let slot = self.slots.get_mut(slot).ok_or(DtnError::InvalidLength)?;
        slot.take(out)
    }

    /// Releases every slot.
    pub fn clear(&mut self) {
        for slot in self.slots.iter_mut() {
            *slot = AduReassemblySlot::new();
        }
    }
}

impl<const SLOTS: usize, const BUF_SIZE: usize, const MAX_RANGES: usize> Default
    for AduReassembler<SLOTS, BUF_SIZE, MAX_RANGES>
{
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fragment_bundle(offset: u8, total: u8, data: &[u8]) -> ([u8; 80], usize) {
        let mut out = [0u8; 80];
        let mut i = 0usize;
        out[i] = 0x9f;
        i += 1;
        out[i..i + 4].copy_from_slice(&[0x8a, 0x07, 0x01, 0x00]); // 10 fields, fragment flag
        i += 4;
        for _ in 0..3 {
            out[i..i + 3].copy_from_slice(&[0x82, 0x01, 0x00]); // dtn:none
            i += 3;
        }
        out[i..i + 3].copy_from_slice(&[0x82, 0x00, 0x01]); // creation [0, 1]
        i += 3;
        out[i..i + 3].copy_from_slice(&[0x19, 0xea, 0x60]); // lifetime 60000 ms
        i += 3;
        out[i] = offset;
        i += 1;
        out[i] = total;
        i += 1;
        out[i..i + 5].copy_from_slice(&[0x85, 0x01, 0x01, 0x00, 0x00]);
        i += 5;
        out[i] = 0x40 | data.len() as u8;
        i += 1;
        out[i..i + data.len()].copy_from_slice(data);
        i += data.len();
        out[i] = 0xff;
        i += 1;
        (out, i)
    }

    #[test]
    fn overlapping_fragments_merge_without_double_counting() {
        let key = AduKey { source_node: 1, creation_ts: 7, creation_seq: 2, total_len: 12 };
        let mut slot = AduReassemblySlot::<16, 4>::new();
        assert!(!slot.insert(key, 0, b"abcdefgh").unwrap());
        assert!(slot.insert(key, 6, b"ghijkl").unwrap());
        assert_eq!(slot.covered_bytes(), 12);
        assert_eq!(slot.range_count(), 1);
        assert!(slot.is_complete());
        let mut adu = [0u8; 16];
        assert_eq!(slot.take(&mut adu), Ok(12));
        assert_eq!(&adu[..12], b"abcdefghijkl");
        assert!(!slot.is_active());
    }

    #[test]
    fn fragments_from_another_adu_are_rejected() {
        let key = AduKey { source_node: 1, creation_ts: 7, creation_seq: 2, total_len: 8 };
        let mut slot = AduReassemblySlot::<16>::new();
        assert!(!slot.insert(key, 0, b"abcd").unwrap());
        let other = AduKey { creation_seq: 3, ..key };
        assert_eq!(slot.insert(other, 4, b"efgh"), Err(DtnError::LengthMismatch));
        assert_eq!(slot.covered_bytes(), 4);
    }

    #[test]
    fn end_to_end_reassembly_of_bpv7_fragment_bundles() {
        let (second, second_len) = fragment_bundle(5, 10, b"world");
        let (first, first_len) = fragment_bundle(0, 10, b"hello");
        let mut table = AduReassembler::<2, 32>::new();
        assert_eq!(
            table.ingest_bundle(&second[..second_len], 1_000),
            Ok(AduStatus::Incomplete { slot: 0, covered: 5, total: 10 })
        );
        assert_eq!(
            table.ingest_bundle(&first[..first_len], 1_000),
            Ok(AduStatus::Complete { slot: 0 })
        );
        let mut adu = [0u8; 32];
        assert_eq!(table.take(0, &mut adu), Ok(10));
        assert_eq!(&adu[..10], b"helloworld");
        table.clear();
        assert!(!table.slots[0].is_active());
    }

    #[test]
    fn reassembles_already_decrypted_payload() {
        // Entry point used by acceptors that apply BCB before ADU reassembly:
        // the key comes from the validated primary block, `data` is plaintext.
        let key = AduKey { source_node: 1, creation_ts: 7, creation_seq: 2, total_len: 10 };
        let mut table = AduReassembler::<2, 32, 4>::new();
        assert_eq!(
            table.ingest_payload(key, 5, b"world"),
            Ok(AduStatus::Incomplete { slot: 0, covered: 5, total: 10 })
        );
        assert_eq!(
            table.ingest_payload(key, 0, b"hello"),
            Ok(AduStatus::Complete { slot: 0 })
        );
        let mut adu = [0u8; 32];
        assert_eq!(table.take(0, &mut adu), Ok(10));
        assert_eq!(&adu[..10], b"helloworld");
    }

    #[test]
    fn reassembles_out_of_order_fragments() {
        let mut slot = ReassemblySlot::<64>::new();
        assert!(!slot.insert_fragment(5, 10, b"world").unwrap());
        assert!(slot.insert_fragment(0, 10, b"hello").unwrap());
        assert!(slot.is_complete());
        assert_eq!(&slot.payload_buffer[..10], b"helloworld");
        assert_eq!(slot.fragment_count(), 2);
    }

    #[test]
    fn duplicate_fragment_is_idempotent() {
        let mut slot = ReassemblySlot::<64>::new();
        assert!(!slot.insert_fragment(0, 8, b"data").unwrap());
        assert!(!slot.insert_fragment(0, 8, b"data").unwrap());
        assert_eq!(slot.bytes_received, 4);
        assert_eq!(slot.fragment_count(), 1);
        assert_eq!(slot.insert_fragment(2, 8, b"ta!!"), Err(DtnError::OverlappingFragment));
        assert_eq!(slot.bytes_received, 4);
    }

    #[test]
    fn partial_overlap_is_rejected_without_state_change() {
        let mut slot = ReassemblySlot::<64>::new();
        slot.insert_fragment(0, 10, b"abcdefgh").unwrap();
        assert_eq!(
            slot.insert_fragment(6, 10, b"ghij"),
            Err(DtnError::OverlappingFragment)
        );
        assert_eq!(slot.bytes_received, 8);
        assert_eq!(slot.fragment_count(), 1);
        assert_eq!(&slot.payload_buffer[..8], b"abcdefgh");
    }

    #[test]
    fn invalid_offsets_lengths_and_caps_are_errors() {
        let mut slot = ReassemblySlot::<8>::new();
        assert_eq!(slot.insert_fragment(0, 9, b"x"), Err(DtnError::FragmentOutOfRange));
        assert_eq!(slot.insert_fragment(7, 8, b"xy"), Err(DtnError::FragmentOutOfRange));
        assert_eq!(slot.insert_fragment(u64::MAX, 8, b"x"), Err(DtnError::LengthOverflow));
        slot.insert_fragment(0, 8, b"abcd").unwrap();
        assert_eq!(slot.insert_fragment(4, 16, b"efgh"), Err(DtnError::LengthMismatch));
    }

    #[test]
    fn full_slot_rejects_extra_fragments_then_reset_reuses_it() {
        let mut slot = ReassemblySlot::<16, 2>::new();
        slot.insert_fragment(0, 6, b"ab").unwrap();
        slot.insert_fragment(2, 6, b"cd").unwrap();
        assert_eq!(slot.insert_fragment(4, 6, b"ef"), Err(DtnError::FragmentTableFull));
        slot.reset();
        assert!(!slot.active);
        assert_eq!(slot.fragment_count(), 0);
        assert!(slot.insert_fragment(0, 6, b"abcdef").unwrap());
    }

    #[test]
    fn completed_slot_cannot_accept_more_fragments() {
        let mut slot = ReassemblySlot::<8>::new();
        assert!(slot.insert_fragment(0, 2, b"ab").unwrap());
        assert_eq!(slot.insert_fragment(2, 2, b"cd"), Err(DtnError::AlreadyComplete));
    }
}
