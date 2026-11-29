//! TRL 5 integration: three-node store-and-forward topology, end-to-end ADU
//! reassembly and the full BPSec source/acceptor chain.
//!
//! This is a host-side demonstration of the integrated software subsystem.
//! A physical 3x ESP32 (or LoRa SX1262) deployment is a separate hardware gate
//! documented in `docs/TRL_EVIDENCE_PLAN.md`.

#![cfg(feature = "bpsec")]

use dtn_core::bpsec::bcb::{verify_bib_then_decrypt, BcbKey, BcbSigner, BcbVerifier};
use dtn_core::bpsec::{BibScope, BibSigner, BibVerifier};
use dtn_core::processor::fragmentation::{AduReassembler, AduStatus};
use dtn_core::processor::pipeline::{IngestionPipeline, RouteDecision};
use dtn_core::routing::cgr::{Contact, ContactGraph};
use dtn_core::storage::outbound::OutboundBundleQueue;
use dtn_core::storage::wal::DirectWal;

fn bundle() -> [u8; 32] {
    [
        0x9f, 0x88, 0x07, 0x00, 0x00,
        0x82, 0x01, 0x00, 0x82, 0x01, 0x00, 0x82, 0x01, 0x00,
        0x82, 0x00, 0x01, 0x19, 0xea, 0x60,
        0x85, 0x01, 0x01, 0x00, 0x00, 0x45, b'h', b'e', b'l', b'l', b'o', 0xff,
    ]
}

fn fragment(offset: u8, total: u8, data: &[u8]) -> ([u8; 80], usize) {
    let mut out = [0u8; 80];
    let mut i = 0usize;
    out[i] = 0x9f;
    i += 1;
    out[i..i + 4].copy_from_slice(&[0x8a, 0x07, 0x01, 0x00]);
    i += 4;
    for _ in 0..3 {
        out[i..i + 3].copy_from_slice(&[0x82, 0x01, 0x00]);
        i += 3;
    }
    out[i..i + 3].copy_from_slice(&[0x82, 0x00, 0x01]);
    i += 3;
    out[i..i + 3].copy_from_slice(&[0x19, 0xea, 0x60]);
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
fn three_node_store_and_forward_chain() {
    let mut graph = ContactGraph::<4, 3>::new();
    graph.insert_contact(Contact::new(1, 2, 0, 5_000, 1_000)).unwrap();
    graph.insert_contact(Contact::new(2, 3, 0, 5_000, 1_000)).unwrap();

    let mut node1_out = OutboundBundleQueue::<4, 256>::new();
    let decision1 = IngestionPipeline::ingest_and_route_cgr::<4, 3, 4, 256, 64, 2>(
        &bundle(),
        1_000,
        &graph,
        1,
        3,
        &mut node1_out,
        None,
        None,
        None,
        None,
    );
    assert!(matches!(decision1, RouteDecision::ForwardNextHop { node_id: 2, .. }));
    node1_out.mark_last_persisted().unwrap();
    let (hop1, forwarded1) = node1_out.front_parts().unwrap();
    assert_eq!(hop1, 2);
    assert_eq!(forwarded1, bundle());

    let mut node2_out = OutboundBundleQueue::<4, 256>::new();
    let decision2 = IngestionPipeline::ingest_and_route_cgr::<4, 3, 4, 256, 64, 2>(
        forwarded1,
        1_000,
        &graph,
        2,
        3,
        &mut node2_out,
        None,
        None,
        None,
        None,
    );
    assert!(matches!(decision2, RouteDecision::ForwardNextHop { node_id: 3, .. }));
    node2_out.mark_last_persisted().unwrap();
    let (hop2, forwarded2) = node2_out.front_parts().unwrap();
    assert_eq!(hop2, 3);

    // Node 3 has no outgoing contact: the bundle must be persisted, never ACKed
    // as transmitted.
    let mut node3_wal = DirectWal::<2>::new();
    let mut node3_out = OutboundBundleQueue::<4, 256>::new();
    let decision3 = IngestionPipeline::ingest_and_route_cgr::<4, 3, 4, 256, 64, 2>(
        forwarded2,
        1_000,
        &graph,
        3,
        1,
        &mut node3_out,
        None,
        Some(&mut node3_wal),
        None,
        None,
    );
    assert_eq!(decision3, RouteDecision::PersistedToWal);
    assert!(node3_out.is_empty());
}

#[test]
fn no_contact_in_graph_falls_back_to_wal() {
    let graph = ContactGraph::<4, 3>::new();
    let mut wal = DirectWal::<2>::new();
    let mut outbound = OutboundBundleQueue::<4, 256>::new();
    let decision = IngestionPipeline::ingest_and_route_cgr::<4, 3, 4, 256, 64, 2>(
        &bundle(),
        1_000,
        &graph,
        1,
        3,
        &mut outbound,
        None,
        Some(&mut wal),
        None,
        None,
    );
    assert_eq!(decision, RouteDecision::PersistedToWal);
}

#[test]
fn fragments_reassemble_end_to_end_after_relay() {
    let (tail, tail_len) = fragment(6, 12, b"world!");
    let (head, head_len) = fragment(0, 12, b"hello ");
    let mut table = AduReassembler::<2, 64>::new();
    assert!(matches!(
        table.ingest_bundle(&tail[..tail_len], 1_000),
        Ok(AduStatus::Incomplete { .. })
    ));
    assert_eq!(
        table.ingest_bundle(&head[..head_len], 1_000),
        Ok(AduStatus::Complete { slot: 0 })
    );
    let mut adu = [0u8; 64];
    assert_eq!(table.take(0, &mut adu).unwrap(), 12);
    assert_eq!(&adu[..12], b"hello world!");
}

#[test]
fn bcb_then_bib_is_verified_at_the_acceptor() {
    let key = BcbKey::A256([0x42; 32]);
    let mut encrypted = [0u8; 256];
    let encrypted_len = BcbSigner::new(key, [0x11; 12], 0)
        .attach(&bundle(), &mut encrypted)
        .unwrap();
    let mut secured = [0u8; 384];
    let secured_len = BibSigner::new([0x42; 32], BibScope::PrimaryAndPayload)
        .attach(&encrypted[..encrypted_len], &mut secured)
        .unwrap();

    let bib = BibVerifier::required([0x42; 32]);
    let bcb = BcbVerifier::required(key);
    let mut plaintext = [0u8; 64];
    assert_eq!(
        verify_bib_then_decrypt(&secured[..secured_len], Some(&bib), &bcb, &mut plaintext).unwrap(),
        5
    );
    assert_eq!(&plaintext[..5], b"hello");

    let mut tampered = secured;
    tampered[secured_len - 2] ^= 0x01;
    assert!(
        verify_bib_then_decrypt(&tampered[..secured_len], Some(&bib), &bcb, &mut plaintext).is_err()
    );
}
