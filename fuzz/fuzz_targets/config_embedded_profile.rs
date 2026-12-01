#![cfg_attr(not(test), no_main)]
use base64::{engine::general_purpose::STANDARD, Engine as _};
#[cfg(not(test))]
use libfuzzer_sys::fuzz_target;
use parallax::config::fuzz::validate_embedded_client_toml;
use parallax::crypto::mldsa;

// Structured config-validation fuzzing for the Apple embedding profile path.
// Raw arbitrary TOML mostly dies in the lexer before reaching business rules, so
// this harness generates syntactically valid client profiles and lets the input
// choose which validation rule is violated. The oracle is two-fold:
//   * the accept/reject result must match the independently selected rule set;
//   * an error must never render the inline bearer secrets back to the embedder.

const STRONG_PSK: &str = "MDEyMzQ1Njc4OWFiY2RlZmdoaWprbG1ub3BxcnN0dXY=";

fn encoded_key(len: usize, seed: u8) -> String {
    let bytes: Vec<u8> = (0..len)
        .map(|i| {
            seed.wrapping_add((i as u8).wrapping_mul(37))
                .rotate_left((i % 8) as u32)
        })
        .collect();
    STANDARD.encode(bytes)
}

fn break_base64(mut value: String) -> String {
    if value.len() > 4 {
        value.insert(value.len() / 2, '!');
    } else {
        value.push('!');
    }
    value
}

fn build_profile(data: &[u8]) -> Option<(String, bool, Vec<String>)> {
    let flags = *data.first()?;
    let port = 1024 + u16::from(*data.get(1)?) * 16;

    let unsafe_listen = flags & 1 != 0;
    let bad_server_addr = flags & 2 != 0;
    let empty_sni = flags & 4 != 0;
    let bad_accept_language = flags & 8 != 0;
    let bad_psk = flags & 16 != 0;
    let bad_server_key = flags & 32 != 0;
    let bad_identity_key = flags & 64 != 0;
    let bad_base64_syntax = flags & 128 != 0;

    let listen = if unsafe_listen {
        format!("0.0.0.0:{port}")
    } else {
        format!("127.0.0.1:{port}")
    };
    let server_addr = match data.get(2).unwrap_or(&0) % 3 {
        0 if bad_server_addr => "example.com".to_owned(),
        1 if bad_server_addr => "example.com:0".to_owned(),
        2 if bad_server_addr => ":443".to_owned(),
        _ => "example.com:443".to_owned(),
    };
    let sni = if empty_sni { "" } else { "www.example.com" };
    let accept_language = if bad_accept_language {
        match data.get(3).unwrap_or(&0) % 4 {
            0 => Some("".to_owned()),
            1 => Some("   ".to_owned()),
            // TOML decodes these escapes into CR/LF before validation.
            2 => Some("bad\\r\\nvalue".to_owned()),
            _ => Some("en-\u{d55c}\u{ae00}".to_owned()),
        }
    } else if data.get(4).unwrap_or(&0).is_multiple_of(2) {
        Some("en-US,en;q=0.9".to_owned())
    } else {
        None
    };

    let mut psk = if bad_psk {
        encoded_key(16, data.get(5).copied().unwrap_or(1))
    } else {
        STRONG_PSK.to_owned()
    };
    let mut server_key = encoded_key(
        if bad_server_key { 31 } else { 32 },
        data.get(6).copied().unwrap_or(2),
    );
    let mut identity_key = encoded_key(
        if bad_identity_key {
            mldsa::public_key_bytes() - 1
        } else {
            mldsa::public_key_bytes()
        },
        data.get(7).copied().unwrap_or(3),
    );
    if bad_base64_syntax {
        match data.get(8).unwrap_or(&0) % 3 {
            0 => psk = break_base64(psk),
            1 => server_key = break_base64(server_key),
            _ => identity_key = break_base64(identity_key),
        }
    }

    let accept_language_line = accept_language
        .as_ref()
        .map(|value| format!("accept_language = \"{value}\"\n"))
        .unwrap_or_default();
    let raw = format!(
        "mode = \"client\"\n\
         [crypto]\n\
         psk = \"{psk}\"\n\
         [client]\n\
         listen = \"{listen}\"\n\
         server_addr = \"{server_addr}\"\n\
         sni = \"{sni}\"\n\
         server_public_key = \"{server_key}\"\n\
         server_identity_public_key = \"{identity_key}\"\n\
         {accept_language_line}"
    );
    let expect_invalid = flags != 0;
    Some((raw, expect_invalid, vec![psk, server_key, identity_key]))
}

fn check_input(data: &[u8]) {
    let Some((raw, expect_invalid, secrets)) = build_profile(data) else {
        return;
    };
    let result = validate_embedded_client_toml(&raw);
    if expect_invalid {
        let err = result.expect_err(&format!(
            "invalid embedded profile was accepted (flags={:#x}):\n{raw}",
            data[0]
        ));
        let rendered = format!("{err}");
        let debug = format!("{err:?}");
        for secret in secrets {
            assert!(
                !rendered.contains(&secret) && !debug.contains(&secret),
                "config error leaked an inline secret"
            );
        }
    } else {
        result.unwrap_or_else(|err| panic!("valid embedded profile was rejected: {err}\n{raw}"));
    }
}

#[cfg(not(test))]
fuzz_target!(|data: &[u8]| check_input(data));

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_profile_is_accepted() {
        check_input(&[0, 4, 0, 0, 0, 1, 2, 3, 0]);
    }

    #[test]
    fn each_business_rule_rejects() {
        for bit in [1u8, 2, 4, 8, 16, 32, 64, 128] {
            let accept_language_case = if bit == 8 { 2 } else { 0 };
            check_input(&[bit, 4, 0, accept_language_case, 0, 1, 2, 3, 0]);
        }
    }
}
