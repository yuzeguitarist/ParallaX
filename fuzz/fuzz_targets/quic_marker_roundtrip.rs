#![cfg_attr(not(test), no_main)]
#[cfg(not(test))]
use libfuzzer_sys::fuzz_target;
use parallax::crypto::quic_marker::{open, seal, MARKER_LEN};

// Structured round-trip oracle for the covert QUIC ClientHello.random marker.
// Unlike a parser-only target, this exercises the whole business invariant the
// stable-:443 carrier depends on: exactly the fresh marker sealed for one
// (PSK, ECDH secret, SNI, DCID) opens; mutations of the carrier or binding
// context must fail closed rather than terminate locally.

fn fixed<const N: usize>(data: &[u8], offset: &mut usize) -> Option<[u8; N]> {
    let bytes = data.get(*offset..*offset + N)?;
    *offset += N;
    Some(bytes.try_into().expect("fixed slice length"))
}

fn fresh(timestamp: u64, now: u64, window: u64) -> bool {
    timestamp <= now.saturating_add(5) && now <= timestamp.saturating_add(window)
}

fn check_input(data: &[u8]) {
    let mut offset = 0;
    let Some(psk) = fixed::<32>(data, &mut offset) else {
        return;
    };
    let Some(secret) = fixed::<32>(data, &mut offset) else {
        return;
    };
    let Some(nonce) = fixed::<12>(data, &mut offset) else {
        return;
    };
    let Some(ts_seed) = fixed::<8>(data, &mut offset) else {
        return;
    };
    let Some(shape) = fixed::<4>(data, &mut offset) else {
        return;
    };

    let ts_seed = u64::from_be_bytes(ts_seed);
    let now = 1_000_000_u64 + u64::from(u16::from_be_bytes([shape[0], shape[1]]));
    let window = u64::from(u16::from_be_bytes([shape[2], shape[3]]));
    let mode = data.get(offset).copied().unwrap_or(0) % 6;
    offset += 1;
    let timestamp = match mode {
        0 => now,
        1 => now.saturating_add(5),
        2 => now.saturating_add(6),
        3 => now.saturating_sub(window),
        4 => now.saturating_sub(window.saturating_add(1)),
        _ => {
            let span = window.saturating_add(2).clamp(1, 1_000_000);
            now.saturating_sub(ts_seed % span)
        }
    }
    .max(1);

    let remaining = &data[offset.min(data.len())..];
    let sni_len = remaining.first().map_or(0, |b| usize::from(b % 48));
    let sni_body = &remaining[usize::from(!remaining.is_empty())..];
    let sni_take = sni_len.min(sni_body.len());
    let sni = &sni_body[..sni_take];
    let after_sni = &sni_body[sni_take..];
    let dcid_len = after_sni.first().map_or(0, |b| usize::from(b % 24));
    let dcid_body = &after_sni[usize::from(!after_sni.is_empty())..];
    let dcid_take = dcid_len.min(dcid_body.len());
    let dcid = &dcid_body[..dcid_take];

    let carrier = seal(&psk, &secret, sni, dcid, timestamp, &nonce);
    let opened = open(&psk, &secret, sni, dcid, &carrier, now, window);
    if fresh(timestamp, now, window) {
        let marker = opened.expect("a fresh marker sealed for the same context must open");
        assert_eq!(marker.nonce, nonce);
        assert_eq!(marker.timestamp, timestamp);
    } else {
        assert!(
            opened.is_none(),
            "a stale or future-skewed marker must fail closed"
        );
    }

    // Any nonzero mutation of the 32-byte carrier must invalidate the 96-bit tag
    // (or change the freshness material it covers), so it cannot still open.
    if let Some(&choice) = dcid_body.get(dcid_take) {
        let index = usize::from(choice) % MARKER_LEN;
        let bit = 1u8 << (choice % 8);
        let mut mutated = carrier;
        mutated[index] ^= bit;
        assert!(
            open(&psk, &secret, sni, dcid, &mutated, now, window).is_none(),
            "a mutated carrier opened: index={index} bit={bit:#x}"
        );
    }

    // Rebinding to a different SNI or DCID must also fail: the tag input is
    // length-prefixed precisely to make these non-interchangeable.
    let other_sni: &[u8] = if sni == b"x" { b"y" } else { b"x" };
    assert!(
        open(&psk, &secret, other_sni, dcid, &carrier, now, window).is_none(),
        "a marker opened under a different SNI"
    );
    let other_dcid: &[u8] = if dcid == b"d" { b"e" } else { b"d" };
    assert!(
        open(&psk, &secret, sni, other_dcid, &carrier, now, window).is_none(),
        "a marker opened under a different DCID"
    );

    // Arbitrary attacker-controlled carrier bytes may be rejected, but never panic.
    if let Some(raw) = data.get(..MARKER_LEN) {
        let arbitrary: &[u8; MARKER_LEN] = raw.try_into().expect("fixed carrier length");
        let _ = open(&psk, &secret, sni, dcid, arbitrary, now, window);
    }
}

#[cfg(not(test))]
fuzz_target!(|data: &[u8]| check_input(data));

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_and_stale_markers_behave() {
        let mut input = vec![7u8; 32 + 32 + 12 + 8];
        input.extend_from_slice(&[0, 0, 0, 30]); // now=1_000_000, window=30
        input.push(0); // timestamp = now
        input.extend_from_slice(b"\x04test\x04dcid\x00");
        check_input(&input);
        input[32 + 32 + 12 + 8 + 4] = 4; // timestamp = now - window - 1
        check_input(&input);
    }
}
