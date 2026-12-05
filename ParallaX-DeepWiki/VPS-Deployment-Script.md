# VPS Deployment Script

> Navigation: [Index](README.md) | [Deployment](Deployment.md) | [Systemd Hardening](Systemd-Service-&-Security-Hardening.md)

## Script

```text
scripts/deploy-vps.sh
```

The script is intentionally self-contained Bash so a normal operator can deploy
without copying source code to the VPS.

## Build modes

| Mode | Behavior |
|---|---|
| `auto` | Prefer native cargo on Linux, then Docker or `cargo-zigbuild` on macOS. |
| `native` | Build with local cargo for the target host. |
| `docker` | Build inside a Rust Docker image. |
| `zigbuild` | Cross-compile with `cargo-zigbuild`. |

Relevant flags:

```text
--build-mode <auto|docker|zigbuild|native>
--linux-target <triple>
--cargo-profile <profile>
--docker-image <image>
--install-build-tools
--no-install-build-tools
```

## Config generation and reuse

By default the script generates fresh configs through the project CLI and stores
them under `target/parallax-deploy/<host>/`. The generated pair uses Standard.
`--reuse-config` reuses those local files and verifies that the deployed
replay-cache path fits the systemd sandbox. Stage any separately referenced
credentials on the server before starting a custom profile. The upload payload
contains the server config, binary, and unit. [Absolute key provisioning](<Post-Quantum-Cryptography-(ML-KEM-&-ML-DSA).md#absolute-key-provisioning>)

When deploying fresh generated credentials over an existing managed installation,
the script first confirms the old service stopped. If it cannot confirm the
stop, it exits before replacing the live binary or config and before removing
any replay journal. After installing the new config, it clears the replay files
for that instance before the new service starts.

## Remote staging

Remote staging uses a private temporary directory created with `umask 077` and
`mktemp -d`. The script uploads staged artifacts and installs them with explicit
modes:

- Binary: `root:root`, `0755`
- Server config and published sealed bundle: `parallax:parallax`, `0600`
- Persistent state directory: `parallax:parallax`, `0700`
- Systemd unit: `root:root`, `0644`

The default flow attempts to seal ordinary server secrets as the service user
before it restarts the server. If sealing a fresh deployment is skipped or
fails, the installer warns that the owner-only config can contain plaintext
credentials. Place a custom config in a dedicated directory to use automatic
sealing. [Secret Store & Sealed Configs](Secret-Store-&-Sealed-Configs.md)

For an Absolute config using a relative offline key reference, provision the
package separately and use `--reuse-config --no-seal`. Automatic sealing runs
from a different directory. To seal the ordinary secrets on the VPS, provision
the same relative layout in a private staging directory, seal as `parallax`,
then install the sealed config and bundle. Run `plx check --require-secrets` as
`parallax` on the installed config with the service's secret-related environment.

## Network tuning

By default the script attempts to enable, in `/etc/sysctl.d/99-parallax-bbr.conf`:

```text
tcp_bbr
net.core.default_qdisc=fq
```

Use `--no-enable-bbr` to skip this step.

Separately, it always writes `/etc/sysctl.d/99-parallax-netbuf.conf` (even with
`--no-enable-bbr`, on Linux), raising the socket-buffer maxima to 64 MiB:

```text
net.core.rmem_max=67108864
net.core.wmem_max=67108864
```

These are the prerequisite for the `[transport]` `tcp_send_buffer_bytes` /
`tcp_recv_buffer_bytes` overrides — without them an explicit `SO_*BUF` is clamped
to the kernel default. Raising the caps does not change autotuning on its own.

If UFW is active, the script allows `443/tcp` with a ParallaX comment.

## Profiling mode

`--profile-mode polar-cloud` can install/configure `parca-agent` and send
profiles to Polar Signals Cloud. Required inputs include:

- bearer token or token file
- Polar project UUID
- remote store address
- node label and labels

Default mode is `none`.

## Safety checks

The script validates:

- SSH target shape
- absolute remote paths
- service-name characters
- no spaces/control characters in sensitive flag values
- mutually exclusive Polar token inputs
- config reuse preconditions

Before privileged writes or service restart, the remote installer checks
existing destination parents for root ownership, real directories, and absence
of group or other write access. It rejects final symlinks and non-regular file
destinations. It creates a missing config directory with mode `0750` and
`root:parallax` ownership. When `runuser` is available, the preflight verifies
that `parallax` can traverse the config and binary directories and their
parents. [Choose a config directory](Deployment.md#remote-artifacts)

Related pages: [Deployment](Deployment.md) and
[Systemd Service & Security Hardening](Systemd-Service-&-Security-Hardening.md).
