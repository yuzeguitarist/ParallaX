# ParallaX deployment

> **Local build. Binary-only upload. No source code on the VPS.**

ParallaX is designed to be deployed as a *local-build, binary-only* system:

- you build the Linux `plx` binary on a trusted local machine;
- you upload only the binary, the server config, and a hardened `systemd` unit;
- the VPS never sees the source tree, the client config, or any of your
  private key material that isn't strictly needed to serve traffic.

`scripts/deploy-vps.sh` automates the full pipeline. It has two front ends:

- **Guided wizard** — run with no arguments. Recommended the first time.
- **Explicit flags** — the same pipeline, scriptable for CI / repeat use.

`scripts/uninstall-vps.sh` is the symmetric tear-down.

---

## Guided wizard (recommended)

From the repository root on the local machine:

```bash
bash scripts/deploy-vps.sh
```

The wizard walks you through SSH target, camouflage origin, public address,
optional Polar Signals profiling, and confirmation. Polar Signals bearer
tokens are pasted at the prompt — no token file needed.

---

## One-command explicit deploy

```bash
bash scripts/deploy-vps.sh root@YOUR_VPS_IP cloudflare.com
```

That command will:

1. Generate a fresh config pair under `target/parallax-deploy/`, grouped by SSH target, SSH port, and service name. Fresh server configs inherit `plx init`'s fail-closed default `allowed_targets = ["*:80", "*:443"]` (HTTP/HTTPS forwarding only; customize `allowed_targets` or set a fixed `data_target` if other egress ports or reverse-proxy mode are needed).
2. Validate the server and client configs (`plx check`).
3. Probe the camouflage target (`plx probe`).
4. Build a Linux `plx` binary locally and use Python 3 to read Cargo's artifact path.
5. Upload the binary, `parallax.server.toml`, and the generated `parallax.service` unit to the VPS.
6. Verify that the uploaded executable runs on the VPS and seal the candidate config.
7. Enable and verify TCP BBR + `fq` on the VPS.
8. Install and restart `parallax.service` through systemd.

The script prints the exact path to the local `parallax.client.toml`. The VPS
needs `runuser` from util-linux to run the candidate as the unprivileged service
user. Sealing is required unless `--no-seal` is passed explicitly. An activation error triggers
restoration of the previous deployment files and a restart if the old unit had
been running. Deploy and uninstall share `/run/parallax-deploy-lock` on the VPS.
A forced kill can leave it behind. Check the service and any staged recovery
files before removing a stale lock. Local config cleanup also requires Python 3
and holds the same local lock as deployment until it finishes.

The uploaded server config is installed at:

```text
/etc/parallax/parallax.toml
```

## Deploy with QUIC enabled

TCP is the default transport. To opt in to experimental QUIC, add
`--enable-quic` when generating a new pair of configs. This sets `enabled = true`
in the `[udp]` section of both files. With `--reuse-config`, the existing files
determine the transport settings. To enable QUIC for an existing pair, edit
both files before reusing them.

```bash
bash scripts/deploy-vps.sh --enable-quic --server-listen 0.0.0.0:8443 \
  root@YOUR_VPS_IP cloudflare.com
```

In explicit-argument mode, the generated client defaults to the SSH host and
the server's listen port. Use `--server-addr` when the address or port reached
by clients differs. In the guided wizard, supply the public `host:port` when
changing the listen port in the advanced options.

QUIC-enabled deployment requires systemd and `ss` from `iproute2`. After
systemd restarts the service, the deployer verifies that its process owns both
TCP and UDP listeners at the configured address. An active UFW receives rules
for the configured address and TCP port, plus its UDP port after that
verification. Wildcard binds authorize only the configured address family.
An IPv6 wildcard adds an IPv6 rule even on a host where the socket also accepts
IPv4-mapped peers. An explicit IPv4-mapped bind uses the corresponding IPv4
destination in UFW. Use an unscoped IPv6 listen address, since deployment rejects
`%zone` addresses. Verify access from the client network separately to cover
provider firewalls and the path between the client and VPS.

## Linux service and credential protection

The managed service uses the dedicated `parallax` account, a read-only system
mount with a private writable state directory, and systemd process isolation.
Custom installation paths must use real, root-owned parent directories that
disallow group and other writes. The service account needs traverse permission
on the config path, for example through a directory owned by `root:parallax`
with mode `0750`. The installer checks these paths before installing files
or restarting the service.

On Unix, config files, plaintext secret references, and the sealing host key
must be regular files owned by the process user with no group or other
permissions. Configs, sidecars, and sealed bundles are limited to 4 MiB each.
`plx check` reports a structure-only result if a secret source is unavailable
and rejects invalid references even when other sources are unavailable.
Run `plx check --require-secrets -c PATH` as the service user with the service's
secret-related environment to verify its credentials resolve before starting it.
Provision Absolute's independent key package separately using the
[Absolute key instructions](./README.md#absolute-offline-key).
For a reused Absolute profile with a relative key reference, automatic sealing
runs in a separate directory and cannot resolve the package beside the live
config. Use `--reuse-config --no-seal` after provisioning the package. To seal
the ordinary secrets, seal as `parallax` in a private staging directory on the
VPS with the same relative file layout, then install the sealed config and
bundle and run `plx check --require-secrets` as `parallax`.

On Linux, the server and standalone SOCKS5 client install a seccomp filter
before accepting connections. Absolute also blocks new program execution
through this filter and requests the kernel's memory-deny-write-execute
protection. The latter is available starting with Linux 6.3. When the kernel
declines an optional runtime protection, ParallaX logs a warning and continues
with the protections that are available. The managed service also applies its
own systemd sandbox and logs warnings to the journal. Set
`RUST_LOG=parallax::process_hardening=info` to see which protections a
standalone process enabled.

These controls limit access from ordinary local processes and contain the
service's privileges. A host administrator with control of the kernel can
replace the service, read its live memory, and access any key it can use.
Sealing protects a copied configuration and bundle when the host key is kept
separate from that copy.

---

## VPS TCP BBR tuning

The deploy script enables VPS-side BBR by default because ParallaX's
single-flow TCP transport is sensitive to congestion control on
high-latency links.

During remote install it:

1. checks whether `bbr` is in `net.ipv4.tcp_available_congestion_control`;
2. loads `tcp_bbr` with `modprobe` when needed;
3. persists module loading in `/etc/modules-load.d/parallax-bbr.conf`;
4. writes `/etc/sysctl.d/99-parallax-bbr.conf`;
5. applies sysctls immediately;
6. fails the deploy if `tcp_congestion_control=bbr` or `default_qdisc=fq`
   cannot be verified.

The `/etc/sysctl.d/99-parallax-bbr.conf` file contains:

```text
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
net.ipv4.tcp_rmem=4096 87380 67108864
net.ipv4.tcp_wmem=4096 65536 67108864
net.ipv4.tcp_mtu_probing=1
```

The script also writes a second, separate drop-in,
`/etc/sysctl.d/99-parallax-netbuf.conf`, **unconditionally** (even with
`--no-enable-bbr`, on Linux):

```text
net.core.rmem_max=67108864
net.core.wmem_max=67108864
```

These raise the socket-buffer maxima to 64 MiB. They are a prerequisite for the
`[transport]` `tcp_send_buffer_bytes` / `tcp_recv_buffer_bytes` overrides: without
them an explicit `SO_SNDBUF`/`SO_RCVBUF` is silently clamped to the kernel default
(~208 KiB). Raising the caps alone does not change autotuning — it only takes
effect when a `[transport]` buffer is actually configured.

Skip remote system tuning explicitly (this skips BBR only; the socket-buffer
maxima are still written):

```bash
bash scripts/deploy-vps.sh --no-enable-bbr root@YOUR_VPS_IP cloudflare.com
```

Manual verification on the VPS:

```bash
sysctl net.ipv4.tcp_available_congestion_control
sysctl net.ipv4.tcp_congestion_control
sysctl net.core.default_qdisc
```

---

## Optional: socket-buffer override for high-RTT / high-BDP links

Off by default. On a long intercontinental path the kernel's TCP autotuning can
under-provision the send/receive window, capping a single flow well below the
link's bandwidth-delay product (BDP). The `[transport]` section lets an operator
pin an explicit window when that happens. **Leave it unset unless you have
measured that autotuning is the bottleneck** — the default (autotuning) is what
keeps full Safari window parity.

Two prerequisites and one covertness rule:

1. The kernel maxima must already be raised (`net.core.wmem_max` /
   `net.core.rmem_max`); the deploy script writes 64 MiB unconditionally on
   Linux (see above). Without that, an explicit buffer is silently clamped to the
   ~208 KiB default — possibly *below* what autotuning would have reached.
2. Size the buffer to the path BDP: `BDP_bytes ≈ bandwidth_bytes_per_sec × RTT_sec`.
   Example: 100 Mbit/s × 300 ms ≈ 3.75 MiB, so `4 * 1024 * 1024` is a reasonable
   start. Over-sizing wastes memory and can add bufferbloat; under-sizing leaves
   throughput on the table.
3. **Covertness:** `tcp_send_buffer_bytes` is wire-invisible (it never changes any
   advertised value). `tcp_recv_buffer_bytes` *does* affect the advertised TCP
   window, so set it only on the **server** (the upload data-sink) and leave it
   unset on the client, where a fixed receive window would flatten the
   autotuning curve away from Safari's. The recv buffer is applied post-accept
   only, so the camouflage SYN is unaffected either way.

Server config (`/etc/parallax/parallax.toml`), to lift a slow client→server
upload on a high-RTT link:

```toml
[transport]
tcp_send_buffer_bytes = 4194304   # 4 MiB, wire-invisible
tcp_recv_buffer_bytes = 4194304   # 4 MiB, server-side upload sink only
```

Client config: prefer leaving `[transport]` unset for full browser parity. If a
slow server→client download is the measured bottleneck, only
`tcp_send_buffer_bytes` is safe to set on the client (it is wire-invisible);
keep `tcp_recv_buffer_bytes` unset.

A logged warning is emitted if the OS clamps the requested buffer below the
value asked for (the usual cause is an un-raised `*mem_max`).

---

## Local build modes

On **Linux**, the script uses native
`cargo build --profile release --locked --quiet --bin plx` by default.

On **macOS**, it prefers Docker when available; otherwise it falls back to
local `cargo-zigbuild` and installs the missing local build helpers
(`zig`, `cargo-zigbuild`, and the Rust Linux target) when possible:

```bash
bash scripts/deploy-vps.sh root@YOUR_VPS_IP cloudflare.com
```

Force the no-Docker path explicitly:

```bash
bash scripts/deploy-vps.sh --build-mode zigbuild root@YOUR_VPS_IP cloudflare.com
```

---

## Optional Polar Signals Cloud profiling

Polar Signals Cloud uses the Parca Agent protocol. ParallaX keeps this
integration opt-in because continuous profiling uploads process symbols,
function names, binary paths, and timing data to a third-party backend.

Use it for staging or short production investigations, **not** as a
default always-on setting for sensitive nodes.

1. Put the Polar Signals bearer token in a local file that is not committed:

   ```bash
   printf '%s' 'psc_v1_YOUR_64_HEX_CHARS' > /tmp/parallax-polar.token
   chmod 600 /tmp/parallax-polar.token
   ```

2. Copy the Polar Signals project UUID from the Cloud project settings. The
   deploy script intentionally rejects project names here because Cloud
   writes need the exact `projectID` gRPC metadata.

3. Deploy with the profiler-friendly Cargo profile. `polar-cloud` refuses
   non-`profiling` builds so the VPS binary keeps embedded DWARF symbols
   for line-level flamegraphs.

   ```bash
   bash scripts/deploy-vps.sh \
     --profile-mode polar-cloud \
     --polar-token-file /tmp/parallax-polar.token \
     --polar-project-id YOUR_POLAR_PROJECT_UUID \
     --cargo-profile profiling \
     root@YOUR_VPS_IP \
     cloudflare.com
   ```

The deploy script uploads the token to:

```text
/etc/parallax/polarsignals.token
```

and installs:

```text
/etc/systemd/system/parca-agent.service
/etc/parallax/polarsignals.env
```

If `parca-agent` is missing, the script installs it through the official
snap package on the VPS. The generated systemd unit calls the stable snap
launcher path `/snap/bin/parca-agent` directly, avoiding boot-order races
with `/usr/local/bin` compatibility links. Use `--parca-agent-channel edge`
only if you explicitly want the snap edge channel.

The default remote store is:

```text
grpc.polarsignals.com:443
```

The Parca Agent local HTTP endpoint is bound to:

```text
127.0.0.1:7071
```

so it is not exposed publicly. To inspect it manually:

```bash
ssh -L 7071:127.0.0.1:7071 root@YOUR_VPS_IP
```

then open:

```text
http://127.0.0.1:7071
```

Check the profiler service:

```bash
ssh root@YOUR_VPS_IP 'sudo systemctl status parca-agent --no-pager'
ssh root@YOUR_VPS_IP 'sudo journalctl -u parca-agent -n 120 --no-pager'
```

**Security notes:**

- `parca-agent` must run with elevated privileges for eBPF profiling.
- Do not pass the Polar token directly on the command line.
- Do not enable process command-line metadata; ParallaX intentionally does
  not set that Parca Agent flag.
- Use `--cargo-profile release` for normal production. Polar Signals Cloud
  deployments use `--cargo-profile profiling`, which embeds full DWARF
  symbols and keeps the binary unstripped for useful flamegraphs.

---

## Explicit production form

Use the explicit form when the SSH name is not the same as the public
address that clients should dial:

```bash
bash scripts/deploy-vps.sh \
  --host root@my-ssh-alias \
  --dest cloudflare.com \
  --server-addr YOUR_VPS_IP:443
```

`--reuse-config` selects the most recently deployed config generation for the
same SSH target, SSH port, and service name. Both local TOML files must still
exist. On port 22 with service name `parallax`, it can also read a legacy
host-only directory. New generations preserve earlier config pairs. In a checkout,
one process at a time can deploy an instance. If SSH does not report the outcome,
the candidate files remain available at the path printed by the script.

> **Migration note (`--reuse-config`):** Server configs now fail closed unless
> either `server.data_target` (fixed reverse-proxy) or a non-empty
> `server.allowed_targets` list is configured, never both. Reusing an older
> server config that omits both fields fails `plx check` with
> `EmptyForwardingPolicy` until you add one (for example,
> `allowed_targets = ["*:80", "*:443"]` or `data_target = "host:port"`).

For unattended / CI use:

```bash
bash scripts/deploy-vps.sh --non-interactive \
  --host root@YOUR_VPS_IP \
  --dest cloudflare.com \
  --server-addr YOUR_VPS_IP:443
```

`--dry-run` prints the full pipeline without executing it.

---

## Start the local client

After the VPS deploy finishes, run this on the local machine:

```bash
plx client -c /path/printed/by/deploy/parallax.client.toml
```

It listens on:

```text
127.0.0.1:1080
```

Test with:

```bash
curl --socks5-hostname 127.0.0.1:1080 https://ifconfig.me
```

If the returned IP is the VPS IP, the tunnel is working.

---

## Domestic-path verification

Use a machine that is actually on the target restricted network. Do not
use a machine that is already routed through another VPN/proxy as the
final proof.

Run:

```bash
plx client -c parallax.client.toml
curl --socks5-hostname 127.0.0.1:1080 https://ifconfig.me
```

Then compare:

```bash
curl https://TARGET_SITE/ -I
curl --socks5-hostname 127.0.0.1:1080 https://TARGET_SITE/ -I
```

The useful signal is:

```text
direct connection fails or is blocked
ParallaX SOCKS connection succeeds
```

---

## Server operations

Check status:

```bash
ssh root@YOUR_VPS_IP 'sudo systemctl status parallax --no-pager'
```

View logs:

```bash
ssh root@YOUR_VPS_IP 'sudo journalctl -u parallax -n 80 --no-pager'
```

Restart:

```bash
ssh root@YOUR_VPS_IP 'sudo systemctl restart parallax'
```

---

## Uninstall

```bash
bash scripts/uninstall-vps.sh
```

The guided uninstaller removes ParallaX from one VPS and can remove the
local client configuration generated by `scripts/deploy-vps.sh`. Explicit
flags mirror the deployer (`--host`, `--service-name`, `--keep-local`,
`--remove-parca-agent`, `--dry-run`, `--yes`, `--non-interactive`, …).
Run `bash scripts/uninstall-vps.sh --help` for the full list.

---

## Notes

- The deploy script does not change local system proxy settings and does
  not touch Surge or any other client-side proxy manager.
- The deploy script leaves inactive firewalls inactive. With an active UFW,
  failure to add a required rule fails the deployment.
- Generated TOML files contain secrets and are ignored by git.
- Server config files are installed with mode `0600` and are validated by
  `plx serve` on every start — incorrect ownership or permissions cause
  the service to refuse to start.
- Startup and `plx check` enforce the fail-closed server forwarding policy
  (either `server.data_target` or a non-empty `server.allowed_targets` list,
  never both); `plx check` prints a warning when an unrestricted `"*:*"`
  wildcard rule is present.
- Carrier stall and fallback-saturation protections — post-connect Linux
  `TCP_USER_TIMEOUT = 30 s`, the 60 s server mux write-stall cap, and the
  16-slot per-source ceiling on the shared 64-slot fallback/cap-shed pool — are
  applied automatically by `plx serve` with no additional `sysctl` or `systemd`
  unit-file changes required.
