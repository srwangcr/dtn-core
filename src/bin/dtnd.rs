use dtn_core::cla::udp::UdpFrameBuffer;
use dtn_core::error::{DtnError, DtnResult};
use dtn_core::processor::pipeline::{IngestionPipeline, RouteDecision};
use dtn_core::routing::interval_tree::{CgrIntervalTree, ContactInterval};
use dtn_core::storage::outbound::OutboundBundleQueue;
use dtn_core::storage::wal::{
    bundle_uid, scan_forwarding_wal_ring, DirectWal, WalWriter, PAGE_SIZE, WAL_STATE_DELIVERED,
};
use dtn_core::telemetry::metrics::SystemMetrics;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::UdpSocket;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const WAL_PATH: &str = "dtn-core-wal.bin";
const WAL_PAGES: usize = 8;
static PACKETS_PROCESSED: AtomicU64 = AtomicU64::new(0);
static BYTES_PROCESSED: AtomicU64 = AtomicU64::new(0);

/// DTN time is milliseconds since 2000-01-01T00:00:00Z (RFC 9171 section 4.2.3),
/// not Unix seconds. Using seconds here makes every non-zero creation timestamp
/// look expired by ~26 years and silently drops otherwise valid bundles.
const DTN_EPOCH_OFFSET_MS: u64 = 946_684_800_000;

fn get_dtn_timestamp_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .map_or(0, |unix_ms| unix_ms.saturating_sub(DTN_EPOCH_OFFSET_MS))
}

/// Host-side ring sink. A real firmware would map Flash sectors here; the
/// daemon persists the same 4096-byte sealed pages to a flat file so boot replay
/// exercises the identical CRC/envelope scanner.
struct FileWalWriter {
    file: File,
    page_index: usize,
}

impl WalWriter for FileWalWriter {
    fn write_page(&mut self, page: &[u8]) -> DtnResult<()> {
        let offset = (self.page_index % WAL_PAGES)
            .checked_mul(PAGE_SIZE)
            .ok_or(DtnError::LengthOverflow)?;
        self.file
            .seek(SeekFrom::Start(offset as u64))
            .map_err(|_| DtnError::Io)?;
        self.file.write_all(page).map_err(|_| DtnError::Io)?;
        self.file.sync_all().map_err(|_| DtnError::Io)?;
        self.page_index = self.page_index.saturating_add(1);
        Ok(())
    }
}

fn load_wal_pages(file: &mut File) -> Result<Vec<[u8; PAGE_SIZE]>, std::io::Error> {
    let expected = WAL_PAGES
        .checked_mul(PAGE_SIZE)
        .ok_or(std::io::Error::other("WAL size overflow"))?;
    let mut raw = vec![0u8; expected];
    let mut read = 0usize;
    while read < expected {
        let n = file.read(&mut raw[read..])?;
        if n == 0 {
            break;
        }
        read += n;
    }
    if read < expected {
        file.set_len(expected as u64)?;
        file.seek(SeekFrom::Start(0))?;
        file.write_all(&raw)?;
        file.sync_all()?;
    }
    Ok(raw
        .chunks_exact(PAGE_SIZE)
        .map(|chunk| {
            let mut page = [0u8; PAGE_SIZE];
            page.copy_from_slice(chunk);
            page
        })
        .collect())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("=== Starting dtn-core Engine Daemon (BPv7) ===");

    let listen_addr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "0.0.0.0:4556".to_owned());
    let wal_path = std::env::var("DTN_WAL_PATH").unwrap_or_else(|_| WAL_PATH.to_owned());
    let socket = UdpSocket::bind(&listen_addr)?;
    socket.set_read_timeout(Some(Duration::from_millis(100)))?;
    println!("[CLA-UDP] Listening on {listen_addr} (High-Throughput Sync Mode)");

    let mut router = CgrIntervalTree::<64>::new();
    let _ = router.insert(ContactInterval::new(0, u64::MAX, 200));

    let mut outbound = OutboundBundleQueue::<16, 1500>::new();
    let metrics = SystemMetrics::new();
    let mut cla_buf = UdpFrameBuffer::<1500>::new();
    let mut rx_bytes = [0u8; 1500];

    // Boot replay: scan the persisted ring with the same envelope validator as
    // the firmware. Only CRC-valid `PendingRoute` records are re-injected.
    let mut wal_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .open(&wal_path)?;
    let pages = load_wal_pages(&mut wal_file)?;
    let mut wal = DirectWal::<WAL_PAGES>::new();
    let mut replayed: Vec<Vec<u8>> = Vec::new();
    let report = scan_forwarding_wal_ring(
        |slot, dst| {
            let Some(page) = pages.get(slot) else { return false; };
            dst.copy_from_slice(page);
            true
        },
        &mut |_slot, _seq, envelope, bundle| {
            if envelope.is_pending_route() {
                replayed.push(bundle.to_vec());
                let _ = wal.append_record(
                    envelope.state,
                    envelope.bundle_uid,
                    envelope.next_hop,
                    bundle,
                );
            }
        },
    );
    wal.set_next_sequence(report.max_seq.wrapping_add(1));
    let mut wal_writer = FileWalWriter { file: wal_file, page_index: 0 };
    let _ = wal.flush_pages(&mut wal_writer);
    if !replayed.is_empty() {
        println!("[WAL] Re-injecting {} pending-route bundle(s)", replayed.len());
        for bundle in &replayed {
            let decision = IngestionPipeline::ingest_and_route::<64, 16, 1500, 1024, WAL_PAGES>(
                bundle,
                get_dtn_timestamp_ms(),
                &router,
                &mut outbound,
                None,
                None,
                Some(&metrics),
            );
            if matches!(decision, RouteDecision::ForwardNextHop { node_id: 200, .. }) {
                let _ = outbound.mark_last_persisted();
                if let Some((next_hop, forwarded)) = outbound.front_parts() {
                    let _ = wal.append_record(WAL_STATE_DELIVERED, bundle_uid(forwarded), next_hop, &[]);
                    outbound.pop();
                }
            }
        }
        let _ = wal.flush_pages(&mut wal_writer);
    }

    // Hilo de Telemetría cada 1 segundo
    let _telemetry_handle = thread::spawn(|| {
        let mut last_bytes = 0u64;
        let mut last_pkts = 0u64;
        loop {
            thread::sleep(Duration::from_secs(1));
            let curr_bytes = BYTES_PROCESSED.load(Ordering::Relaxed);
            let curr_pkts = PACKETS_PROCESSED.load(Ordering::Relaxed);
            let delta_bytes = curr_bytes.saturating_sub(last_bytes);
            let delta_pkts = curr_pkts.saturating_sub(last_pkts);
            if delta_pkts > 0 {
                let bytes_per_sec = delta_bytes as f64;
                let (value, unit) = if bytes_per_sec < 1024.0 {
                    (bytes_per_sec, "B/s")
                } else if bytes_per_sec < 1024.0 * 1024.0 {
                    (bytes_per_sec / 1024.0, "KB/s")
                } else {
                    (bytes_per_sec / (1024.0 * 1024.0), "MB/s")
                };
                println!(
                    "[METRICS] Ingesta Red: {:.2} {} | Throughput: {} pkts/s | Total Ingestados: {}",
                    value, unit, delta_pkts, curr_pkts
                );
            }
            last_bytes = curr_bytes;
            last_pkts = curr_pkts;
        }
    });

    println!("[CORE] Engine initialized. Listening for high-speed burst...");

    loop {
        if let Ok((len, _src)) = socket.recv_from(&mut rx_bytes) {
            let raw_data = &rx_bytes[..len];

            if cla_buf.ingest_raw_packet(raw_data).is_ok() {
                let decision = cla_buf.process_to_pipeline::<64, 16, 1500, 1024, WAL_PAGES>(
                    get_dtn_timestamp_ms(),
                    &router,
                    &mut outbound,
                    Some(&mut wal),
                    Some(&metrics),
                );

                // Host daemon has no Flash verification step; mark the entry
                // visible only after the simulated persistence point.
                if outbound.has_pending() {
                    let _ = outbound.mark_last_persisted();
                }
                if let Some((next_hop, bundle)) = outbound.front_parts() {
                    // The real daemon would hand `bundle` to its CLA here.
                    let _ = wal.append_record(
                        WAL_STATE_DELIVERED,
                        bundle_uid(bundle),
                        next_hop,
                        &[],
                    );
                    outbound.pop();
                }
                if decision != RouteDecision::DropExpiredOrMalformed
                    && decision != RouteDecision::DropIntegrityFailed
                {
                    let _ = wal.flush_pages(&mut wal_writer);
                }
            }

            PACKETS_PROCESSED.fetch_add(1, Ordering::Relaxed);
            BYTES_PROCESSED.fetch_add(len as u64, Ordering::Relaxed);
            cla_buf.clear();
        }
    }
}
