//! Integration stress test for the parser → ring → WAL → disk path.
//!
//! The old `test/stress_pipeline.rs` directory was never compiled by Cargo and
//! used a removed `WalWriter` signature. This is the executable replacement.

use dtn_core::error::DtnResult;
use dtn_core::parser::primary_block::parse_primary_block;
use dtn_core::processor::state_machine::{BundleProcessor, ProcessStatus};
use dtn_core::storage::ring_buffer::LockFreeRingBuffer;
use dtn_core::storage::wal::{DirectWal, WalWriter};

struct MockDiskWriter {
    written_pages: usize,
}

impl WalWriter for MockDiskWriter {
    fn write_page(&mut self, _page: &[u8]) -> DtnResult<()> {
        self.written_pages += 1;
        Ok(())
    }
}

#[test]
fn stress_cbor_ring_wal_pipeline() {
    const ITERATIONS: usize = 5_000;

    let valid_bundle = [
        0x9f, 0x88, 0x07, 0x00, 0x00,
        0x82, 0x01, 0x00, 0x82, 0x01, 0x00, 0x82, 0x01, 0x00,
        0x82, 0x00, 0x01, 0x19, 0xea, 0x60,
        0x85, 0x01, 0x01, 0x00, 0x00, 0x45, b'h', b'e', b'l', b'l', b'o', 0xff,
    ];
    let parsed = parse_primary_block(&valid_bundle).unwrap();
    assert_eq!(
        BundleProcessor::process_bundle(&valid_bundle, 1_000, None).status,
        ProcessStatus::Accepted
    );

    let mut ring: LockFreeRingBuffer<8192> = LockFreeRingBuffer::new();
    let (mut producer, mut consumer) = ring.split();
    let mut wal: DirectWal<4> = DirectWal::new();
    let mut disk = MockDiskWriter { written_pages: 0 };
    let mut read_buf = [0u8; 64];

    for _ in 0..ITERATIONS {
        producer.push(parsed.raw).expect("ring push failed");
        let len = consumer.pop(&mut read_buf);
        assert_eq!(len, parsed.raw.len());
        wal.append(&read_buf[..len]).expect("WAL append failed");
        if wal.full_pages() > 0 {
            wal.flush_pages(&mut disk).expect("WAL flush failed");
        }
    }

    assert!(disk.written_pages >= ITERATIONS);
}
