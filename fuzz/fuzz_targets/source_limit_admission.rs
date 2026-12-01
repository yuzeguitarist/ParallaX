#![cfg_attr(not(test), no_main)]
#[cfg(not(test))]
use libfuzzer_sys::fuzz_target;
use parallax::handshake::source_limit::{SourceLimiter, SourcePermit};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

// Differential oracle for the server's per-source admission control. The input
// drives an interleaving of admissions and permit drops across IPv4, IPv4-mapped
// IPv6, same-/64 IPv6, rotating-/64-in-one-/48 IPv6, and different-/48 IPv6
// sources. A reference model written from the module's contract must agree with
// every accept/reject decision. The generated key space is deliberately smaller
// than the limiter's minimum idle-map bound (4096), so time-based idle eviction
// cannot mask the concurrency accounting being checked here.

const MIN_SOURCE_SHARE: usize = 16;
const AGG_V6_PREFIX_LEN: u8 = 48;
const AGG_V6_FANOUT: u32 = 4;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum RefKey {
    V4([u8; 4]),
    V6([u8; 16]),
}

struct RefLimiter {
    cap_v4: u32,
    cap_v6: u32,
    aggregate_cap_v6: u32,
    v6_prefix_len: u8,
    active: HashMap<RefKey, u32>,
    agg_v6: HashMap<[u8; 16], u32>,
}

impl RefLimiter {
    fn new(cap_v4: u32, cap_v6: u32, v6_prefix_len: u8, connection_limit: usize) -> Self {
        let source_share = (connection_limit / 4)
            .max(MIN_SOURCE_SHARE.min(connection_limit * 3 / 4))
            .max(1);
        let source_share = u32::try_from(source_share).unwrap_or(u32::MAX);
        let raw_cap_v6 = cap_v6;
        let cap_v4 = cap_v4.min(source_share);
        let cap_v6 = cap_v6.min(source_share);
        Self {
            cap_v4,
            cap_v6,
            aggregate_cap_v6: raw_cap_v6.saturating_mul(AGG_V6_FANOUT).min(source_share),
            v6_prefix_len,
            active: HashMap::new(),
            agg_v6: HashMap::new(),
        }
    }

    fn key_for(&self, ip: IpAddr) -> RefKey {
        match ip {
            IpAddr::V4(v4) => RefKey::V4(v4.octets()),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => RefKey::V4(v4.octets()),
                None => RefKey::V6(masked_v6(v6, self.v6_prefix_len)),
            },
        }
    }

    fn agg_key_for(&self, key: &RefKey) -> Option<[u8; 16]> {
        match key {
            RefKey::V6(bytes) => {
                let prefix = AGG_V6_PREFIX_LEN.min(self.v6_prefix_len);
                Some(masked_v6(Ipv6Addr::from(*bytes), prefix))
            }
            RefKey::V4(_) => None,
        }
    }

    fn try_admit(&mut self, ip: IpAddr) -> Option<RefKey> {
        let key = self.key_for(ip);
        let cap = match key {
            RefKey::V4(_) => self.cap_v4,
            RefKey::V6(_) => self.cap_v6,
        };
        if let Some(agg_key) = self.agg_key_for(&key) {
            if self.agg_v6.get(&agg_key).copied().unwrap_or(0) >= self.aggregate_cap_v6 {
                return None;
            }
        }
        if self.active.get(&key).copied().unwrap_or(0) >= cap {
            return None;
        }
        *self.active.entry(key).or_insert(0) += 1;
        if let Some(agg_key) = self.agg_key_for(&key) {
            *self.agg_v6.entry(agg_key).or_insert(0) += 1;
        }
        Some(key)
    }

    fn drop_permit(&mut self, key: RefKey) {
        if let Some(count) = self.active.get_mut(&key) {
            *count = count.saturating_sub(1);
        }
        if let Some(agg_key) = self.agg_key_for(&key) {
            if let Some(count) = self.agg_v6.get_mut(&agg_key) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.agg_v6.remove(&agg_key);
                }
            }
        }
    }
}

fn masked_v6(addr: Ipv6Addr, prefix_len: u8) -> [u8; 16] {
    let mut octets = addr.octets();
    let prefix = prefix_len.min(128) as usize;
    let full_bytes = prefix / 8;
    let rem_bits = prefix % 8;
    if rem_bits != 0 && full_bytes < 16 {
        let mask = 0xFFu8 << (8 - rem_bits);
        octets[full_bytes] &= mask;
        for byte in octets.iter_mut().skip(full_bytes + 1) {
            *byte = 0;
        }
    } else {
        for byte in octets.iter_mut().skip(full_bytes) {
            *byte = 0;
        }
    }
    octets
}

fn generated_ip(op: &[u8]) -> IpAddr {
    match op[1] % 6 {
        // Two small IPv4 customer blocks, 96 distinct /32s total.
        0 | 1 => IpAddr::V4(Ipv4Addr::new(10, op[1] % 2, op[2] % 3, op[3] % 16)),
        // The same IPv4 space through IPv4-mapped IPv6 must share the v4 cap.
        2 => IpAddr::V6(Ipv4Addr::new(10, op[1] % 2, op[2] % 3, op[3] % 16).to_ipv6_mapped()),
        // Two adjacent /48s, six /64s each, four hosts per /64: enough collision
        // structure to exercise per-prefix and aggregate caps without eviction.
        _ => IpAddr::V6(Ipv6Addr::new(
            0x2001,
            0x0db8,
            (op[1] % 2) as u16,
            (op[2] % 6) as u16,
            0,
            0,
            0,
            (op[3] % 4) as u16,
        )),
    }
}

fn check_input(data: &[u8]) {
    if data.len() < 4 {
        return;
    }
    let cap_v4 = (data[0] % 5) as u32;
    let cap_v6 = (data[1] % 5) as u32;
    let connection_limit = 1 + (data[2] % 64) as usize;
    let v6_prefix_len = match data[3] % 4 {
        0 => 32,
        1 => 56,
        2 => 64,
        _ => 128,
    };

    let real = SourceLimiter::new(cap_v4, cap_v6, v6_prefix_len, connection_limit);
    let mut model = RefLimiter::new(cap_v4, cap_v6, v6_prefix_len, connection_limit);
    let mut held: Vec<(RefKey, SourcePermit)> = Vec::new();

    for op in data[4..].as_chunks::<5>().0 {
        if op[0] % 10 < 7 {
            let ip = generated_ip(op);
            let key = model.key_for(ip);
            let expected = model.try_admit(ip).is_some();
            let got = Arc::clone(&real).try_admit(ip);
            assert_eq!(
                got.is_some(),
                expected,
                "source-limit divergence for {ip:?}: real={} ref={expected} \
                 caps=({cap_v4},{cap_v6}) conn={connection_limit} prefix={v6_prefix_len}",
                got.is_some()
            );
            if let Some(permit) = got {
                held.push((key, permit));
            }
        } else if !held.is_empty() {
            let index = (op[1] as usize) % held.len();
            let (key, permit) = held.swap_remove(index);
            drop(permit);
            model.drop_permit(key);
        }
    }
}

#[cfg(not(test))]
fuzz_target!(|data: &[u8]| check_input(data));

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregate_rotation_sequence_matches() {
        let script = [
            4, 1, 20, 2, // caps: v6=1, /64 prefix
            0, 3, 0, 0, 0, // admit first /64
            0, 3, 1, 0, 0, // admit rotating /64 in same /48
            0, 3, 2, 0, 0, // another rotating /64
            0, 3, 3, 0, 0, // fill the fourth aggregate slot
            7, 0, 0, 0, 0, // drop one permit
            0, 3, 4, 0, 0, // released aggregate capacity admits another /64
        ];
        check_input(&script);

        // The differential oracle compares outcomes but does not itself require
        // the final readmission to succeed. Assert that branch explicitly so this
        // seed fails if permit drop stops releasing aggregate capacity.
        let real = SourceLimiter::new(4, 1, 64, 21);
        let admissions = [
            [0, 3, 0, 0, 0],
            [0, 3, 1, 0, 0],
            [0, 3, 2, 0, 0],
            [0, 3, 3, 0, 0],
        ];
        let mut held = Vec::new();
        for op in admissions {
            let ip = generated_ip(&op);
            held.push(
                Arc::clone(&real)
                    .try_admit(ip)
                    .expect("four distinct /64s fill the aggregate cap"),
            );
        }
        drop(held.swap_remove(0));
        let ip = generated_ip(&[0, 3, 4, 0, 0]);
        assert!(
            Arc::clone(&real).try_admit(ip).is_some(),
            "released aggregate capacity admits another rotating /64"
        );
    }
}
