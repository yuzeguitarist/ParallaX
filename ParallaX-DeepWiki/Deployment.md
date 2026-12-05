# Deployment

> Navigation: [Index](README.md) | [VPS Script](VPS-Deployment-Script.md) | [Systemd Hardening](Systemd-Service-&-Security-Hardening.md)

## Deployment model

ParallaX uses a local-build, binary-only VPS deployment model:

1. Build the Linux `plx` binary on a trusted local machine.
2. Generate server/client configs locally.
3. Upload only the binary, server config, and systemd unit.
4. Keep the source tree and local client config off the VPS.

The main implementation is `scripts/deploy-vps.sh`.

## Guided deploy

```bash
bash scripts/deploy-vps.sh
```

The wizard asks for the SSH target, camouflage destination, server address,
optional advanced settings, and optional profiling integration.

## Explicit deploy

```bash
bash scripts/deploy-vps.sh root@1.2.3.4 cloudflare.com
```

Equivalent flag form:

```bash
bash scripts/deploy-vps.sh \
  --host root@1.2.3.4 \
  --dest cloudflare.com \
  --server-addr 1.2.3.4:443
```

## Local artifacts

Deploy artifacts are staged under:

```text
target/parallax-deploy/<host>/
```

Typical contents:

- `plx` build output source path
- `parallax.server.toml`
- `parallax.client.toml`
- `parallax.service`
- optional Polar Signals / parca-agent files

Use `--reuse-config` to reuse generated configs from that directory.

## Remote artifacts

Defaults:

| Artifact | Default path |
|---|---|
| binary | `/usr/local/bin/plx` |
| server config | `/etc/parallax/parallax.toml` |
| sealed bundle (on successful sealing) | `/etc/parallax/parallax.toml.secrets.enc` |
| state directory | `/var/lib/parallax` |
| sealing host key | `/var/lib/parallax/host.key` |
| systemd unit | `/etc/systemd/system/parallax.service` |
| replay cache | `/var/lib/parallax/parallax-replay.cache` |

The systemd server runs as `parallax`. The server config and its installed
bundle use mode `0600` and are owned by that account. The dedicated state
directory uses mode `0700`. Keep the host key separate when exporting a config
or bundle. [Secret Store & Sealed Configs](Secret-Store-&-Sealed-Configs.md)

For `--remote-config`, choose a dedicated directory such as `/etc/parallax-alt`.
Existing directories in the installation path must be real, root-owned
directories with group and other write access disabled. The `parallax` account
needs search permission on each ancestor and on the config directory. An
existing `root:parallax` directory with mode `0750` works when its parents are
also traversable. Systemd's `ProtectHome` hides home directories from the service.
See [installer checks](VPS-Deployment-Script.md#safety-checks).

Absolute's independent key package is provisioned separately on both endpoints.
On the server, place it in the dedicated config directory or on a separate
read-only mount visible to the service. Run `plx check --require-secrets -c PATH`
as `parallax` with the service's secret-related environment before starting the
profile. [Absolute key provisioning](<Post-Quantum-Cryptography-(ML-KEM-&-ML-DSA).md#absolute-key-provisioning>)

## Post-deploy client

```bash
plx client -c target/parallax-deploy/<host>/parallax.client.toml
curl --socks5-hostname 127.0.0.1:1080 https://ifconfig.me
```

## Uninstall

Guided:

```bash
bash scripts/uninstall-vps.sh
```

Explicit:

```bash
bash scripts/uninstall-vps.sh --host root@1.2.3.4 --yes
```

The uninstaller can remove the service, binary, config, local deploy directory,
BBR + socket-buffer sysctl files, UFW rule, and optionally parca-agent.

Related pages: [VPS Deployment Script](VPS-Deployment-Script.md) and
[Systemd Service & Security Hardening](Systemd-Service-&-Security-Hardening.md).
