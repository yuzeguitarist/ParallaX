# Secret Store & Sealed Configs

> Navigation: [Index](README.md) | [Configuration Reference](Configuration-Reference.md) | [Systemd Service & Security Hardening](Systemd-Service-&-Security-Hardening.md)

## Purpose

`plx seal` encrypts the ordinary `crypto.psk`, `server.private_key`, and
`server.identity_secret_key` fields under a host-local key and rewrites the
config to reference the resulting bundle. Absolute's independent physical-entropy
package stays separate from the config, ordinary sidecars, sealed bundle, and
host key. See [Absolute key provisioning](<Post-Quantum-Cryptography-(ML-KEM-&-ML-DSA).md#absolute-key-provisioning>).

For the reference syntax (`{ sealed = "bundle.enc#field" }`) and how it composes
with the file/env forms, see the secret-source table in
[Configuration Reference](Configuration-Reference.md). This page documents the
mechanism and its threat model.

## Threat model

Sealing protects copied configs and bundles when the host key stays out of the
copy. Anyone who obtains the host key along with the bundle can decrypt it,
including an administrator who can read the deployment's files or inspect its
live memory. Keep the host key separate from config and bundle exports.

## How a secret is sealed

| Element | Detail |
|---|---|
| Host key | A random 32-byte key encoded as Base64, default `/var/lib/parallax/host.key` (override with `$PARALLAX_HOST_KEY_FILE`). Store it in a regular file owned by the running user with mode `0600`. |
| Per-secret KEK | `HKDF-SHA256(ikm = host_key, salt = random 32B, info = "parallax-seal-v1\|<entry-name>")`. |
| Sealing AEAD | The base64 secret text is sealed with XChaCha20-Poly1305 (24-byte random nonce), AAD = `version ‖ bundle_id ‖ entry-name`. |
| Bundle | Regular TOML file of at most 4 MiB with version `1`, a random per-bundle id, and named sealed entries (`{salt, nonce, ciphertext}`). The installer writes its bundles with mode `0600`. |

New entry names are `config-<hash>.<field>`, where `<hash>` is the hexadecimal
SHA-256 of the config's canonical path and `<field>` is `psk`, `private_key`, or
`identity_secret_key`. This keeps different configs' secrets separate even when
they share a bundle. The loader looks up the reference's literal entry name; it
does not recompute the namespace from the config path when loading.

The random **bundle id** is bound into every entry's AAD. Every seal, including a
re-seal, rotates that id and re-encrypts retained entries, so an old entry cannot
be spliced into a different or re-sealed bundle. This does not prevent restoring
an entire older bundle.

## Why HKDF salt vs IKM

The host key is the HKDF **input keying material**, and the per-secret salt is
random per entry, so two machines never derive the same KEK even for the same field
value. Each entry name gets a distinct `info` label, so the KEK for one entry
cannot decrypt another entry.

## Memory hygiene

Host-key bytes and resolved plaintext are held in `Zeroizing` wrappers and scrubbed
on drop; stack copies made during sealing/opening are explicitly zeroized. This
matches the zeroization discipline used across the crypto subsystems.

## API surface (`src/secret_store.rs`)

- `load_host_key(path)` / `create_host_key(path)` — load (with permission checks) or
  generate the host keyfile; `create_host_key` refuses to overwrite an existing one.
- `seal_all(host_key, secrets)` — seal `(field, base64_secret)` pairs into a
  `SealedBundle`.
- `seal_into(bundle, host_key, secrets)` — add or replace named entries, retaining
  the other entries and rotating the bundle id. Retained entries must decrypt
  under the same host key or the operation fails without changing the bundle.
- `read_bundle(path)` — deserialize a TOML sealed bundle.
- `open_sealed_reference(base, "path#field", overrides)` — resolve a `sealed`
  reference to its plaintext base64 (used by the config loader).
- Constants: `DEFAULT_HOST_KEY_PATH = "/var/lib/parallax/host.key"`,
  `HOST_KEY_ENV = "PARALLAX_HOST_KEY_FILE"`, `BUNDLE_VERSION = 1`.

## Operator workflow

```bash
# 1. Have a config whose secrets are inline or in a sidecar.
# 2. Machine-bind them: encrypts secrets into a sealed bundle and rewrites
#    the config to reference it, then attempts to remove the plaintext sidecars it read
#    (creates the host keyfile if absent).
plx seal --config parallax.toml
# Optional: --output <bundle path>   (default <config-path>.secrets.enc)
#           --host-key <path>        (default $PARALLAX_HOST_KEY_FILE or the path above)

# 3. Check that the config and bundle resolve with the host key.
plx check --require-secrets --config parallax.toml
```

The default appends `.secrets.enc` to the full config path:
`parallax.server.toml` uses `parallax.server.toml.secrets.enc`, while
`parallax.client.toml` uses `parallax.client.toml.secrets.enc`. The rewritten PSK
reference for `parallax.toml` looks like:

```toml
psk = { sealed = "parallax.toml.secrets.enc#config-<hash>.psk" }
```

When the bundle is next to the config, the reference uses its file name and
resolves relative to the config directory. An `--output` in another directory
produces an absolute bundle reference. A custom `--host-key` path is not stored
in the config; set `PARALLAX_HOST_KEY_FILE` to that path in the runtime environment.

On Unix the loader rejects final-component symlinks for both the bundle and
host key. Run `plx check --require-secrets` as the account that will use the files,
with the secret-related environment used by the process. Plain `plx check` can
report structure-only validation if a bundle or host key is missing. A present
bundle that is malformed, fails authentication, or omits the requested entry
fails validation in either mode.

## Re-sealing and legacy references

`plx seal` first resolves the config's current secrets, including existing sealed
references. It then writes config-scoped entries and rewrites the references.
An explicit `--output` can share a bundle across configs: re-sealing or replacing
one config's secrets retains the other configs' entry names and secret values.
An unreadable output bundle, or a retained entry that cannot decrypt under the
selected host key, aborts the operation rather than overwriting that bundle.

Legacy references such as `parallax.secrets.enc#psk` remain readable. Re-sealing
without `--output` migrates that config to `<config-path>.secrets.enc` and leaves
the old bundle untouched. To keep using the old shared bundle, pass
`--output parallax.secrets.enc`; its bare entries are retained for configs that
still reference them. The same default-path rule applies when re-sealing a config
that previously used any other explicit output. Re-sealing after moving a config
uses its new canonical path's namespace and defaults to the new
`<config-path>.secrets.enc`. Only entries already in the selected output bundle
are retained; a different previously referenced bundle is left untouched, and its
other entries are not copied into the output.

## Drift risks

The `version`/`bundle_id`/AEAD/AAD shape is a wire format for the sealed bundle —
changing it breaks existing bundles. Keep this page aligned with the secret-source
table in [Configuration Reference](Configuration-Reference.md) and the project
`SECURITY.md` secret-handling threat model.
