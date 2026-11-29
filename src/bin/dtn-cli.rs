use dtn_core::processor::state_machine::{BundleProcessor, ProcessStatus};
use std::env;
use std::net::UdpSocket;
use std::time::{SystemTime, UNIX_EPOCH};

const DTN_EPOCH_OFFSET_MS: u64 = 946_684_800_000;
const LIFETIME_MS: u64 = 60_000;

fn print_usage() {
    println!("dtn-cli v0.1.1 - DTN Engine Control Tool");
    println!("Usage:");
    println!("  dtn-cli send <target_ip:port> <message>");
    println!("  dtn-cli ping <target_ip:port>");
    println!("Examples:");
    println!("  dtn-cli send 127.0.0.1:4556 \"Hello Outer Space\"");
    println!("  dtn-cli ping 127.0.0.1:4556");
}

fn push_uint(out: &mut Vec<u8>, value: u64) {
    match value {
        0..=23 => out.push(value as u8),
        24..=0xff => out.extend_from_slice(&[0x18, value as u8]),
        0x100..=0xffff => out.extend_from_slice(&[0x19, (value >> 8) as u8, value as u8]),
        0x1_0000..=0xffff_ffff => out.extend_from_slice(
            &[
                0x1a,
                (value >> 24) as u8,
                (value >> 16) as u8,
                (value >> 8) as u8,
                value as u8,
            ],
        ),
        _ => out.extend_from_slice(
            &[
                0x1b,
                (value >> 56) as u8,
                (value >> 48) as u8,
                (value >> 40) as u8,
                (value >> 32) as u8,
                (value >> 24) as u8,
                (value >> 16) as u8,
                (value >> 8) as u8,
                value as u8,
            ],
        ),
    }
}

fn push_byte_string_header(out: &mut Vec<u8>, len: usize) {
    match len {
        0..=23 => out.push(0x40 | len as u8),
        24..=0xff => out.extend_from_slice(&[0x58, len as u8]),
        0x100..=0xffff => out.extend_from_slice(&[0x59, (len >> 8) as u8, len as u8]),
        _ => out.extend_from_slice(&[
            0x5a,
            (len >> 24) as u8,
            (len >> 16) as u8,
            (len >> 8) as u8,
            len as u8,
        ]),
    }
}

fn dtn_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .map_or(0, |unix_ms| unix_ms.saturating_sub(DTN_EPOCH_OFFSET_MS))
}

/// Builds a real RFC 9171 bundle: indefinite array, 8-field canonical primary
/// block and a definite-length Payload Block (type 1, number 1).
fn make_valid_bundle(payload: &[u8]) -> Result<(Vec<u8>, u64), String> {
    let now = dtn_time_ms();
    let mut bundle = Vec::with_capacity(payload.len() + 48);
    bundle.push(0x9f); // indefinite bundle array
    bundle.push(0x88); // primary block: 8 fields
    for value in [7u64, 0, 0] {
        push_uint(&mut bundle, value); // version, flags, CRC type
    }
    for _ in 0..3 {
        bundle.extend_from_slice(&[0x82, 0x01, 0x00]); // dtn:none (destination/source/report-to)
    }
    bundle.push(0x82); // creation timestamp [now_ms, 0]
    push_uint(&mut bundle, now);
    push_uint(&mut bundle, 0);
    push_uint(&mut bundle, LIFETIME_MS);
    bundle.extend_from_slice(&[0x85, 0x01, 0x01, 0x00, 0x00]); // payload canonical block
    push_byte_string_header(&mut bundle, payload.len());
    bundle.extend_from_slice(payload);
    bundle.push(0xff); // break

    // Self-check: never send a bundle the bundled state machine would reject.
    let result = BundleProcessor::process_bundle(&bundle, now, None);
    if result.status != ProcessStatus::Accepted {
        return Err(format!("generated bundle rejected: {:?}", result.status));
    }
    Ok((bundle, now))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().collect();

    if args.len() < 3 {
        print_usage();
        return Ok(());
    }

    let command = &args[1];
    let target_addr = &args[2];
    let socket = UdpSocket::bind("0.0.0.0:0")?;

    match command.as_str() {
        "send" => {
            if args.len() < 4 {
                println!("Error: Missing message payload.");
                return Ok(());
            }
            let (raw_bundle, _now) = make_valid_bundle(args[3].as_bytes())?;
            socket.send_to(&raw_bundle, target_addr)?;
            println!(
                "[CLI] Valid BPv7 bundle sent to {} ({} bytes)",
                target_addr,
                raw_bundle.len()
            );
        }
        "ping" => {
            let (ping_bundle, _now) = make_valid_bundle(b"PING")?;
            socket.send_to(&ping_bundle, target_addr)?;
            println!("[CLI] Ping BPv7 bundle dispatched to {}", target_addr);
        }
        _ => {
            print_usage();
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_bundle_is_accepted_by_the_state_machine() {
        let (bundle, now) = make_valid_bundle(b"hello").unwrap();
        assert_eq!(
            BundleProcessor::process_bundle(&bundle, now, None).status,
            ProcessStatus::Accepted
        );
        assert_eq!(*bundle.last().unwrap(), 0xff);
    }
}
