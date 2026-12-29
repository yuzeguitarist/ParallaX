# Systemd Service & Security Hardening

> Navigation: [Index](README.md) | [Deployment](Deployment.md) | [Configuration](Configuration-Reference.md)

## Unit shape

`scripts/deploy-vps.sh` writes a `parallax.service` unit with:

```text
ExecStart=/usr/local/bin/plx serve -c /etc/parallax/parallax.toml
WorkingDirectory=/var/lib/parallax
User=parallax
Group=parallax
Restart=always
RestartSec=3
LimitNOFILE=1048576
LimitMEMLOCK=infinity
LimitCORE=0
UMask=0077
```

The exact binary/config paths can be changed with deploy-script flags.

## Systemd sandboxing

The generated unit enables:

- `NoNewPrivileges=true`
- `ProtectSystem=strict`
- `ProtectHome=true`
- `PrivateTmp=true`
- `PrivateDevices=true`
- `ProtectHostname=true`
- `ProtectClock=true`
- `ProtectControlGroups=true`
- `ProtectKernelLogs=true`
- `ProtectKernelModules=true`
- `ProtectKernelTunables=true`
- `LockPersonality=true`
- `MemoryDenyWriteExecute=true`
- `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`
- `RestrictNamespaces=true`
- `RestrictRealtime=true`
- `RestrictSUIDSGID=true`
- `KeyringMode=private`
- `ProtectProc=invisible`
- `SystemCallArchitectures=native`
- `SystemCallFilter=@system-service @memlock seccomp` and `SystemCallFilter=~@debug`
- `SystemCallErrorNumber=EPERM`
- `ReadWritePaths=/var/lib/parallax`
- `AmbientCapabilities=CAP_NET_BIND_SERVICE`
- `CapabilityBoundingSet=CAP_NET_BIND_SERVICE`

`CAP_NET_BIND_SERVICE` allows binding to port 443 without making the service a
general-purpose privileged process. The unit allows `seccomp` so the daemon can
install its own process-wide filter after reading its keys.

## Filesystem layout

| Path | Mode / role |
|---|---|
| `/usr/local/bin/plx` | root-owned executable, mode `0755` |
| `/etc/parallax/parallax.toml` | server config, owned by `parallax`, mode `0600` |
| `/var/lib/parallax` | private state directory, owned by `parallax`, mode `0700` |
| `/var/lib/parallax/parallax-replay.cache` | default replay cache |

The service's persistent writes stay under `/var/lib/parallax`. See
[Deployment](Deployment.md#remote-artifacts) for custom installation paths.

## In-process hardening

The CLI applies best-effort core-dump protection before reading or generating
secrets. On Linux it asks the kernel to set `PR_SET_DUMPABLE=0`, which prevents
core capture through a piped handler and restricts debugger attachment by
ordinary local processes when applied.
Long-lived secret buffers use best-effort `mlock` and `MADV_DONTDUMP` where
supported, and secret buffers are zeroized on drop. The server discards the
resolved Base64 private keys immediately after decoding the runtime keys.

| Linux tier | Runtime policy |
|---|---|
| Standard and Fortress | The server and standalone SOCKS5 client install a process-wide seccomp denylist before opening listeners. It returns `EPERM` for `ptrace`, cross-process memory operations, `kcmp`, `pidfd_open`, and `pidfd_getfd` when called by ParallaX threads. |
| Absolute | Includes the same policy and also denies `execve` and `execveat` after setup. It requests `PR_SET_MDWE` to prevent memory mappings from gaining execute permissions. |

`PR_SET_MDWE` is available starting with Linux 6.3. If the kernel or an enclosing
sandbox rejects an optional control, ParallaX continues with the available
protections. The systemd unit has its own `MemoryDenyWriteExecute` policy.
`PARALLAX_DISABLE_SECCOMP=1` skips the in-process seccomp filter for diagnostics.
The iOS and macOS embedding host owns the embedded client's process policy.

A host administrator with control of the kernel can inspect live memory,
replace the service, and access credentials the daemon can use. The isolation
above limits ordinary local processes and the permissions of the daemon itself.

## Logs and debugging

```bash
ssh root@HOST 'systemctl status parallax --no-pager'
ssh root@HOST 'journalctl -u parallax -n 80 --no-pager'
```

Set `RUST_LOG=parallax::process_hardening=info` to see which in-process controls
were installed or skipped. Use `RUST_LOG=parallax=debug` for handshake diagnostics.

Related pages: [Replay Protection](Replay-Protection.md) and
[VPS Deployment Script](VPS-Deployment-Script.md).
