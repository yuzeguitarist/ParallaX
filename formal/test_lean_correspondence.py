"""Exercise the normal Lean source gate against isolated production-code mutations."""

import json
from pathlib import Path
import runpy
import shutil
import tempfile
import unittest


LEAN_DIR = Path(__file__).resolve().with_name("lean")
GATE = runpy.run_path(str(LEAN_DIR / "check_correspondence.py"))
ROOT = GATE["ROOT"]
MANIFEST = GATE["MANIFEST"]
check_source_contracts = GATE["check_source_contracts"]
source_span = GATE["source_span"]
REGIONS = {
    region["id"]: region
    for group in json.loads(MANIFEST.read_text()).values()
    for region in group["regions"]
}


def copy_sources(root):
    paths = {region["path"] for region in REGIONS.values()}
    paths.update(f"formal/lean/{model}" for model in GATE["MODELS"])
    for relative in paths:
        destination = root / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / relative, destination)


class LeanSourceContractTests(unittest.TestCase):
    def test_baseline_and_unrelated_edit_pass(self):
        self.assertEqual(len(REGIONS), 50)
        self.assertEqual(set(check_source_contracts()), set(REGIONS))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            copy_sources(root)
            path = root / "src/crypto/session.rs"
            path.write_text(path.read_text() + "\n// Unrelated edit outside the reviewed regions.\n")
            self.assertEqual(set(check_source_contracts(root)), set(REGIONS))

    def test_contract_omission_is_rejected(self):
        groups = json.loads(MANIFEST.read_text())
        del groups["absolute_identity"]
        with tempfile.TemporaryDirectory() as directory:
            manifest = Path(directory) / MANIFEST.name
            manifest.write_text(json.dumps(groups))
            with self.assertRaisesRegex(ValueError, "missing absolute_identity_from_either_sound_verifier"):
                check_source_contracts(manifest=manifest)

    def test_security_semantics_mutations_are_rejected(self):
        cases = (
            ("nonce_width", "usize = 12", "usize = 16"),
            ("nonce_xor", "sequence.to_be_bytes()", "sequence.to_le_bytes()"),
            ("nonce_xor", "*dst ^= src;", "*dst ^= src & 0x7f;"),
            ("sequence_state", ".checked_add(count)", ".checked_add(count.saturating_sub(1))"),
            ("sequence_state", "self.next = 0;", "self.next = 0; self.poisoned = false;"),
            ("sequence_batch_assignment", "base_sequence + index as u64", "base_sequence"),
            ("aes_record_limits", "1 << 23", "1 << 24"),
            ("aes_record_preflight", "blocks > AES_GCM_MAX_AUTH_BLOCKS", "blocks > usize::MAX"),
            (
                "aes_record_receive_size",
                "header.payload_len > OUTER_TLS_RECORD_LIMIT",
                "header.payload_len > OUTER_TLS_RECORD_LIMIT + 1",
            ),
            ("aes_record_receive_range", "self.open_slice_in_place(record)?", "self.open_unchecked(record)?"),
            ("aes_record_receive_slice", "self.ensure_open_budget(1)?;", ""),
            ("aes_record_receive_parallel", "self.ensure_open_budget(record_count)?;", ""),
            ("wire_cipher_tag", "_ => None,", "_ => Some(CipherSuite::ChaCha20Poly1305),"),
            ("data_aead_server_selection", "data_aead.validate_for(pq_mode)?;", ""),
            ("data_aead_client_policy", "if selected != required", "if selected == required"),
            ("data_aead_server_rekey_call", "cipher_suite,", "CipherSuite::ChaCha20Poly1305,"),
            (
                "data_aead_server_rekey",
                "client_open.rekey_with_suite(suite,",
                "client_open.rekey_with_suite(CipherSuite::ChaCha20Poly1305,",
            ),
            (
                "data_aead_client_runtime_rekey_call",
                "cipher_suite,",
                "crate::crypto::session::CipherSuite::ChaCha20Poly1305,",
            ),
            (
                "data_aead_client_rekey",
                ".rekey_with_suite(suite, next_keys.server_key",
                ".rekey_with_suite(CipherSuite::ChaCha20Poly1305, next_keys.server_key",
            ),
            (
                "data_aead_provider_selection",
                "CipherSuite::Aes256Gcm => &AES_256_GCM,",
                "CipherSuite::Aes256Gcm => &CHACHA20_POLY1305,",
            ),
            ("client_runtime_exchange_checks", "data_session.check_data_cipher_suite(cipher_suite)?;", ""),
            ("client_runtime_authentication_gate", ".await?;\n\n    Ok((server, data_session))", ".await.ok();\n\n    Ok((server, data_session))"),
            ("absolute_verifiers", "Ok(slh::verify(slh_public_key, slh_signature, &message)?)", "Ok(())"),
        )
        for identifier, original, replacement in cases:
            with self.subTest(region=identifier, original=original), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                copy_sources(root)
                region = REGIONS[identifier]
                path = root / region["path"]
                source = path.read_text()
                span = source_span(source, region)
                self.assertEqual(source.count(span), 1)
                self.assertEqual(span.count(original), 1)
                mutant = span.replace(original, replacement, 1)
                self.assertNotEqual(mutant, span)
                path.write_text(source.replace(span, mutant, 1))
                with self.assertRaisesRegex(ValueError, rf"{identifier} \[.*\]: expected .* observed"):
                    check_source_contracts(root)

    def test_commented_copy_with_qualified_replacement_is_rejected(self):
        # F-017 regression: preserving the reviewed function in a block comment
        # while changing the compiled implementation via extern/unsafe/const
        # qualifiers must never pass the source gate.
        qualifiers = (
            'pub extern "C" ',
            'pub(crate) extern "Rust" ',
            "pub unsafe ",
            "pub const ",
            "extern ",
        )
        for qualifier in qualifiers:
            with self.subTest(qualifier=qualifier), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                copy_sources(root)
                region = REGIONS["nonce_xor"]
                path = root / region["path"]
                source = path.read_text()
                span = source_span(source, region)
                fn_idx = span.index("fn record_nonce_from")
                line_start = span.rfind("\n", 0, fn_idx) + 1
                indent = span[line_start:fn_idx]
                leading_ws = indent[: len(indent) - len(indent.lstrip(" \t"))]
                mutated_live = (
                    span[:line_start]
                    + f"{leading_ws}{qualifier}"
                    + span[fn_idx:]
                )
                mutated_live = mutated_live.replace("*dst ^= src;", "*dst ^= 0;", 1)
                attack = f"/*\n{span}\n*/\n{mutated_live}"
                path.write_text(source.replace(span, attack, 1))
                with self.assertRaisesRegex(ValueError, r"nonce_xor \[.*\]: expected .* observed"):
                    check_source_contracts(root)

    def test_cfg_and_macro_decoy_bypasses_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            copy_sources(root)
            region = REGIONS["nonce_xor"]
            path = root / region["path"]
            source = path.read_text()
            span = source_span(source, region)
            # Attaching #[cfg(any())] to the reviewed function and adding a modified live copy.
            mutated_live = span.replace("*dst ^= src;", "*dst ^= 0;", 1)
            path.write_text(source.replace(span, f"#[cfg(any())]\n{span}\n{mutated_live}", 1))
            with self.assertRaisesRegex(ValueError, r"nonce_xor \[.*\]"):
                check_source_contracts(root)
            # Wrapping the reviewed function in a macro_rules! discard macro.
            path.write_text(source.replace(span, f"discard! {{\n{span}\n}}\n", 1))
            with self.assertRaisesRegex(ValueError, r"nonce_xor \[.*\]"):
                check_source_contracts(root)


if __name__ == "__main__":
    unittest.main()
