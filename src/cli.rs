use std::{
    fmt::Write as _,
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::Context;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use clap::{Parser, Subcommand};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

use crate::{
    bench::{self, BenchmarkOptions},
    client::runtime,
    config::{
        require_host_port, same_file, AllowedTarget, Config, Mode, ReplayCacheWritability,
        SecretSource, DEFAULT_REPLAY_CACHE_PATH,
    },
    crypto::{
        identity,
        pq::PqMode,
        session::{derive_client_keys, AeadCodec, X25519KeyPair},
        slh,
    },
    handshake::server,
    netmatrix, probe, process_hardening,
    runtime_guard::RuntimeGuard,
    secret_store, speed,
    transport::tcp::bump_nofile_soft_limit,
};

#[derive(Debug, Parser)]
#[command(
    name = "parallax",
    version,
    about = "ParallaX proxy protocol CLI (plx)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Validate parallax.toml and fail fast on unsafe or incomplete settings.
    Check {
        #[arg(short, long, default_value = "parallax.toml")]
        config: PathBuf,
        /// On success, print only the server bind address and whether UDP is enabled.
        #[arg(long)]
        server_listener: bool,
        /// Require every secret source to resolve using the current user's privileges.
        #[arg(long)]
        require_secrets: bool,
    },
    /// Generate an X25519 key pair for the ParallaX control plane.
    Keygen,
    /// Import hardware entropy as an independent Absolute key.
    #[command(alias = "keygen-absolute")]
    ImportAbsoluteKey {
        /// Owner-only file containing exactly 32 raw bytes from a physical TRNG.
        #[arg(long)]
        entropy_file: PathBuf,
        /// New owner-only TOML key file. Existing files are preserved.
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Locally verify AEAD key derivation with generated ephemeral material.
    CryptoSelfTest,
    /// Run the ParallaX server handshake/fallback listener.
    Serve {
        #[arg(short, long, default_value = "parallax.toml")]
        config: PathBuf,
    },
    /// Run the ParallaX local SOCKS5 client.
    Client {
        #[arg(short, long, default_value = "parallax.toml")]
        config: PathBuf,
    },
    /// Run a one-shot ParallaX network speed test against the configured server.
    Speed {
        #[arg(short, long, default_value = "parallax.toml")]
        config: PathBuf,
        /// Emit a machine-readable evidence report.
        #[arg(long)]
        json: bool,
    },
    /// Run a reproducible controlled-network (RTT/bandwidth) speed matrix
    /// against the configured server, via an emulated TCP loopback shaper.
    #[command(name = "netmatrix")]
    NetMatrix {
        #[arg(short, long, default_value = "parallax.toml")]
        config: PathBuf,
        /// Emit a machine-readable JSON document instead of the text table.
        #[arg(long)]
        json: bool,
    },
    /// Run the ParallaX protocol benchmark suite (CPU-only, fixed-parameter).
    ///
    /// The suite is intentionally non-configurable: case counts and payload
    /// sizes are baked into the binary so reported numbers stay comparable
    /// across releases.
    #[command(name = "bench")]
    Benchmark {
        /// Run the smoke profile (~1% of the iteration budget). Useful for
        /// CI checks and quick sanity sweeps.
        #[arg(long)]
        quick: bool,
        /// Emit a machine-readable JSON document instead of the text table.
        #[arg(long)]
        json: bool,
    },
    /// Print paired client/server parallax.toml templates with fresh keys.
    ConfigTemplate {
        #[arg(long, default_value = "0.0.0.0:443")]
        server_listen: String,
        #[arg(long, default_value = "127.0.0.1:1080")]
        client_listen: String,
        #[arg(long, default_value = "YOUR_VPS_IP:443")]
        server_addr: String,
        #[arg(long, default_value = "example.com:443")]
        fallback_addr: String,
        #[arg(long, default_value = "example.com")]
        sni: String,
    },
    /// Check a camouflage target. Easy mode: plx probe example.com
    Probe {
        /// Domain, domain:port, or https://domain. If omitted, read parallax.toml.
        dest: Option<String>,
        #[arg(short, long, default_value = "parallax.toml")]
        config: PathBuf,
    },
    /// Generate a ready-to-edit config from one camouflage domain.
    Init {
        /// Camouflage domain, domain:port, or https://domain.
        dest: String,
        #[arg(long, default_value = "YOUR_VPS_IP:443")]
        server_addr: String,
        #[arg(long, default_value = "0.0.0.0:443")]
        server_listen: String,
        #[arg(long, default_value = "127.0.0.1:1080")]
        client_listen: String,
        /// Directory for parallax.server.toml and parallax.client.toml.
        #[arg(short, long, default_value = ".")]
        output: PathBuf,
        /// Write secrets inline into the config files (legacy, leak-unsafe).
        /// By default secrets go into separate 0600 sidecar files the config
        /// only references, so a leaked config alone is not a bearer credential.
        #[arg(long)]
        inline_secrets: bool,
        /// Enable QUIC in both generated configurations.
        #[arg(long)]
        enable_quic: bool,
        /// Post-quantum mode for both profiles. Absolute requires a separate physical-entropy key.
        #[arg(long, value_enum, default_value = "standard", ignore_case = true)]
        pq_mode: PqMode,
        /// Fixed upstream TCP forwarding target (host:port); disables client-selected targets.
        #[arg(long, conflicts_with = "allow_targets")]
        data_target: Option<String>,
        /// Authorized forwarding target rule (<host-pattern>:<port-spec>, repeatable).
        /// Defaults to ["*:80", "*:443"] when neither --data-target nor --allow-target is set.
        #[arg(
            long = "allow-target",
            value_name = "RULE",
            conflicts_with = "data_target"
        )]
        allow_targets: Vec<String>,
    },
    /// Machine-bind regular config secrets in a sealed bundle. The separate
    /// Absolute key remains in its independently provisioned file.
    Seal {
        #[arg(short, long, default_value = "parallax.toml")]
        config: PathBuf,
        /// Sealed bundle output path (default: <config-path>.secrets.enc).
        #[arg(long)]
        output: Option<PathBuf>,
        /// Host keyfile path (default: $PARALLAX_HOST_KEY_FILE or
        /// /var/lib/parallax/host.key). Created if it does not exist.
        #[arg(long)]
        host_key: Option<PathBuf>,
        /// Remove the dedicated init-generated sidecar after sealing. Use only if this config is its sole consumer.
        #[arg(long)]
        remove_generated_sidecar: bool,
    },
}

pub async fn run() -> anyhow::Result<()> {
    let command = Cli::parse().command;
    let tracing = tracing_subscriber::fmt().with_env_filter(EnvFilter::from_default_env());
    if matches!(
        command,
        Command::Speed { json: true, .. }
            | Command::NetMatrix { json: true, .. }
            | Command::Benchmark { json: true, .. }
            | Command::Check {
                server_listener: true,
                ..
            }
    ) {
        tracing.with_writer(std::io::stderr).init();
    } else {
        tracing.init();
    }

    handle_command(command).await
}

async fn handle_command(command: Command) -> anyhow::Result<()> {
    // Disable core dumps / ptrace dumpability before any subcommand runs. The
    // one-shot key-generating commands mint private keys and PSKs; without
    // this a crash mid-keygen could spill fresh private keys into a core file. The
    // call is idempotent and best-effort, so the long-lived paths that also
    // harden via prepare_long_lived_process() are unaffected.
    process_hardening::harden_current_process();
    match command {
        Command::Check {
            config,
            server_listener,
            require_secrets,
        } => check_config(config, server_listener, require_secrets)?,
        Command::Keygen => print_keypair(),
        Command::ImportAbsoluteKey {
            entropy_file,
            output,
        } => import_absolute_key(&entropy_file, &output)?,
        Command::CryptoSelfTest => crypto_self_test()?,
        Command::Serve { config } => run_server(config).await?,
        Command::Client { config } => run_client(config).await?,
        Command::Speed { config, json } => run_speed(config, json).await?,
        Command::NetMatrix { config, json } => run_netmatrix(config, json).await?,
        Command::Benchmark { quick, json } => run_benchmark(quick, json)?,
        Command::ConfigTemplate {
            server_listen,
            client_listen,
            server_addr,
            fallback_addr,
            sni,
        } => print_config_template(
            &server_listen,
            &client_listen,
            &server_addr,
            &fallback_addr,
            &sni,
        )?,
        Command::Probe { dest, config } => run_probe(dest, config).await?,
        Command::Init {
            dest,
            server_addr,
            server_listen,
            client_listen,
            output,
            inline_secrets,
            enable_quic,
            pq_mode,
            data_target,
            allow_targets,
        } => write_init_config(
            &dest,
            &server_addr,
            &server_listen,
            &client_listen,
            &output,
            InitOptions {
                inline_secrets,
                enable_quic,
                pq_mode,
                data_target,
                allow_targets,
            },
        )?,
        Command::Seal {
            config,
            output,
            host_key,
            remove_generated_sidecar,
        } => seal_config(
            &config,
            output.as_deref(),
            host_key.as_deref(),
            remove_generated_sidecar,
        )?,
    }
    Ok(())
}

fn check_config(
    config: PathBuf,
    server_listener: bool,
    require_secrets: bool,
) -> anyhow::Result<()> {
    let result = if require_secrets {
        Config::load(&config).map(|config| (config, true))
    } else {
        Config::load_for_check(&config)
    };
    let (cfg, secrets_validated) =
        result.with_context(|| format!("failed to load {}", config.display()))?;
    if server_listener {
        let Some(server) = cfg.server.as_ref().filter(|_| cfg.mode == Mode::Server) else {
            anyhow::bail!("--server-listener requires a server configuration");
        };
        println!("{} {}", server.listen, cfg.udp.enabled);
        return Ok(());
    }
    if secrets_validated {
        println!(
            "ok: {} mode config and secrets validated ({})",
            cfg.mode,
            config.display()
        );
    } else {
        println!(
            "warning: {} mode config structure and permissions validated ({}). \
             One or more secret sources are unavailable.",
            cfg.mode,
            config.display()
        );
    }
    let profile = match cfg.mode {
        Mode::Client => cfg.client.as_ref().map(|c| (c.pq_mode, c.data_aead)),
        Mode::Server => cfg.server.as_ref().map(|s| (s.pq_mode, s.data_aead)),
    };
    if let Some((pq_mode, data_aead)) = profile {
        let mode_name = match pq_mode {
            PqMode::Legacy => "standard",
            PqMode::Frodo => "fortress",
            PqMode::High => "absolute",
        };
        println!(
            "crypto profile: pq_mode={mode_name}, data_aead={}, experimental_quic={}",
            data_aead.as_str(),
            cfg.udp.enabled
        );
    }
    if secrets_validated && cfg.has_low_entropy_psk() {
        println!(
            "warning: crypto.psk appears to have low entropy, so it is guessable; a \
             server refuses to start with it."
        );
        println!(
            "         Regenerate it with a CSPRNG (e.g. `plx init` or \
             `openssl rand -base64 32`) on BOTH ends."
        );
    }
    match cfg.replay_cache_writability() {
        ReplayCacheWritability::NotServer | ReplayCacheWritability::Writable => {}
        ReplayCacheWritability::ParentMissingCreatable { missing } => {
            println!(
                "ok: replay-cache directory {} does not exist yet but is creatable on server start",
                missing.display()
            );
        }
        ReplayCacheWritability::NotWritable {
            dir,
            intended_parent,
        } => {
            println!(
                "warning: replay-cache directory {} is not writable by this user; the server will \
                 fail to open its replay cache on start.",
                dir.display()
            );
            println!(
                "         Create it with the right ownership (e.g. `sudo install -d -o $USER {}`) \
                 or set server.replay_cache_path to a writable path.",
                intended_parent.display()
            );
        }
    }
    let inline = cfg.inline_secret_fields();
    if inline.is_empty() {
        println!("ok: secrets are referenced/sealed; this config file alone is not a credential");
    } else {
        println!(
            "warning: secrets are stored inline ({}); this config file is a bearer credential.",
            inline.join(", ")
        );
        println!(
            "         Anyone who obtains it can use or impersonate this deployment. Run \
             `plx seal` to machine-bind the secrets, or move them into a 0600 sidecar file."
        );
    }
    for (field, ip) in cfg.internal_outbound_targets() {
        println!(
            "warning: {field} = an internal/special IP ({ip}) (loopback, private, link-local \
             incl. the cloud metadata endpoint, or unspecified)."
        );
        println!(
            "         For the camouflage origin this should normally be a public address; \
             ensure this is intentional."
        );
    }
    if cfg.mode == Mode::Server {
        if let Some(server) = cfg.server.as_ref() {
            if server.data_target.is_some() {
                println!("forwarding policy: fixed server.data_target");
            } else {
                println!(
                    "forwarding policy: allowlist ({} rule(s))",
                    server.allowed_targets.len()
                );
                if cfg.has_unrestricted_forwarding_target() {
                    println!(
                        "warning: server.allowed_targets includes wildcard \"*:*\" (unrestricted \
                         public forwarding on all ports; private/internal IPs stay blocked)."
                    );
                    println!(
                        "         Prefer explicit host/port rules (e.g. [\"*:80\", \"*:443\"]) \
                         or a fixed server.data_target unless arbitrary ports are required."
                    );
                }
            }
        }
    }
    Ok(())
}

fn print_keypair() {
    let pair = X25519KeyPair::generate();
    println!("private_key = \"{}\"", STANDARD.encode(pair.private));
    println!("public_key = \"{}\"", STANDARD.encode(pair.public));
}

fn crypto_self_test() -> anyhow::Result<()> {
    let server = X25519KeyPair::generate();
    let client = X25519KeyPair::generate();
    let psk = [0x5a_u8; 32];
    let transcript_hash = [0x53_u8; 32];
    let keys = derive_client_keys(&psk, &client.private, &server.public, &transcript_hash)?;
    let mut enc = AeadCodec::new(keys.client_key, keys.client_nonce);
    let mut dec = AeadCodec::new(keys.client_key, keys.client_nonce);
    let ciphertext = enc.seal(b"parallax", b"self-test")?;
    let plaintext = dec.open(&ciphertext, b"self-test")?;
    anyhow::ensure!(plaintext == b"parallax", "AEAD self-test mismatch");
    println!("ok: crypto self-test passed");
    Ok(())
}

async fn run_server(config: PathBuf) -> anyhow::Result<()> {
    prepare_long_lived_process();
    let cfg = load_config(&config)?;
    cfg.protect_secret_memory();
    server::run(cfg).await?;
    Ok(())
}

async fn run_client(config: PathBuf) -> anyhow::Result<()> {
    prepare_long_lived_process();
    let cfg = load_config(&config)?;
    cfg.protect_secret_memory();
    let _guard = RuntimeGuard::acquire_client(&cfg)?;
    let absolute = cfg
        .client
        .as_ref()
        .is_some_and(|client| client.pq_mode == PqMode::High);
    process_hardening::install_runtime_sandbox(absolute);
    runtime::run(cfg).await?;
    Ok(())
}

async fn run_speed(config: PathBuf, json: bool) -> anyhow::Result<()> {
    prepare_long_lived_process();
    let cfg = load_config(&config)?;
    cfg.protect_secret_memory();
    let _guard = RuntimeGuard::acquire_speed(&cfg)?;
    runtime::configure_cli_socket_buffers(&cfg);
    let report = speed::run(cfg).await?;
    if json {
        print!("{}", report.to_json());
    } else {
        print!("{}", report.to_text());
    }
    Ok(())
}

async fn run_netmatrix(config: PathBuf, json: bool) -> anyhow::Result<()> {
    prepare_long_lived_process();
    let cfg = load_config(&config)?;
    cfg.protect_secret_memory();
    let _guard = RuntimeGuard::acquire_speed(&cfg)?;
    runtime::configure_cli_socket_buffers(&cfg);
    netmatrix::run(cfg, json).await?;
    Ok(())
}

fn run_benchmark(quick: bool, json: bool) -> anyhow::Result<()> {
    let options = if quick {
        BenchmarkOptions::quick()
    } else {
        BenchmarkOptions::standard()
    };
    let report = bench::run(options)?;
    if json {
        println!("{}", report.to_json());
    } else {
        print!("{}", report.to_text());
    }
    Ok(())
}

async fn run_probe(dest: Option<String>, config: PathBuf) -> anyhow::Result<()> {
    let (target, sni) = probe_target(dest, &config)?;
    let report = probe::probe(target, sni).await?;
    print!("{}", report.summary());
    // Exit non-zero on a "Not recommended" verdict (including TCP/TLS connection
    // failures, which score as Bad). This lets callers — notably the guided
    // deploy, which only surfaces probe output on a non-zero exit — detect an
    // unsuitable camouflage target instead of silently deploying it.
    if matches!(report.verdict, probe::ProbeVerdict::Bad) {
        anyhow::bail!(
            "camouflage target is Not recommended (score {}/100); pick a reachable TLS 1.3 origin",
            report.score
        );
    }
    Ok(())
}

#[derive(Default)]
struct InitOptions {
    inline_secrets: bool,
    enable_quic: bool,
    pq_mode: PqMode,
    data_target: Option<String>,
    allow_targets: Vec<String>,
}

enum InitForwardingPolicy {
    Fixed(String),
    Allowlist(Vec<AllowedTarget>),
}

impl InitForwardingPolicy {
    fn from_init_args(
        data_target: Option<String>,
        allow_targets: Vec<String>,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            !(data_target.is_some() && !allow_targets.is_empty()),
            "--data-target and --allow-target cannot both be set"
        );
        if let Some(target) = data_target {
            require_host_port("server.data_target", &target)?;
            return Ok(Self::Fixed(target));
        }
        if allow_targets.is_empty() {
            return Ok(Self::Allowlist(AllowedTarget::default_web_targets()));
        }
        let parsed = allow_targets
            .into_iter()
            .map(|raw| {
                raw.parse::<AllowedTarget>()
                    .map_err(|err| anyhow::anyhow!("invalid --allow-target `{raw}`: {err}"))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        Ok(Self::Allowlist(parsed))
    }

    fn render_server_toml_line(&self) -> String {
        match self {
            Self::Fixed(target) => format!("data_target = {}\n", toml_basic_string(target)),
            Self::Allowlist(rules) => {
                let items: Vec<String> = rules
                    .iter()
                    .map(|rule| toml_basic_string(&rule.to_string()))
                    .collect();
                format!("allowed_targets = [{}]\n", items.join(", "))
            }
        }
    }
}

fn write_init_config(
    dest: &str,
    server_addr: &str,
    server_listen: &str,
    client_listen: &str,
    output: &Path,
    options: InitOptions,
) -> anyhow::Result<()> {
    let InitOptions {
        inline_secrets,
        enable_quic,
        pq_mode,
        data_target,
        allow_targets,
    } = options;
    let forwarding = InitForwardingPolicy::from_init_args(data_target, allow_targets)?;
    let target = probe::ProbeTarget::parse(dest)?;
    let slh_keys = (pq_mode == PqMode::High)
        .then(slh::keypair)
        .transpose()
        .context("generate SLH-DSA server identity")?;
    let km = generate_init_key_material(slh_keys)?;
    if inline_secrets {
        let mut generated = render_inline_config(
            server_listen,
            client_listen,
            server_addr,
            &target.authority(),
            &target.host,
            &km,
            pq_mode,
            &forwarding,
        );
        if enable_quic {
            enable_quic_for_pair(&mut generated.server, &mut generated.client);
        }
        write_init_files(output, &generated)?;
    } else {
        let mut generated = generate_referenced_config(
            server_listen,
            client_listen,
            server_addr,
            &target.authority(),
            &target.host,
            &km,
            pq_mode,
            &forwarding,
        );
        if enable_quic {
            enable_quic_for_pair(&mut generated.server, &mut generated.client);
        }
        write_referenced_init_files(output, &generated)?;
    }
    if pq_mode == PqMode::High {
        println!(
            "Absolute requires a separately provisioned key. Capture 32 raw bytes from a \
             trusted physical TRNG on an offline machine and run \
             `plx import-absolute-key --entropy-file entropy.raw --output {ABSOLUTE_SECRETS_FILE}`. \
             Place a copy alongside each config through a separate secure channel."
        );
    }
    Ok(())
}

fn enable_quic_for_pair(server: &mut String, client: &mut String) {
    for config in [server, client] {
        config.push_str("\n[udp]\nenabled = true\n");
    }
}

fn import_absolute_key(entropy_file: &Path, output: &Path) -> anyhow::Result<()> {
    let key = crate::config::read_absolute_entropy_file(entropy_file)
        .context("read raw Absolute hardware entropy")?;
    let record = crate::config::encode_absolute_key_file(&key);
    write_secret_file(output, record.as_str())
}

/// Encrypt a config's secrets into a machine-bound sealed bundle and rewrite the
/// config to reference it. See [`crate::secret_store`] for the crypto + threat
/// model.
fn seal_config(
    config: &Path,
    output: Option<&Path>,
    host_key: Option<&Path>,
    remove_generated_sidecar: bool,
) -> anyhow::Result<()> {
    let config_dir = secret_store::file_parent(config);
    let bundle_path = output.map(Path::to_path_buf).unwrap_or_else(|| {
        let mut path = config.as_os_str().to_owned();
        path.push(".secrets.enc");
        PathBuf::from(path)
    });
    // Both names can be atomically replaced, so lock their stable parent
    // directories. Order locks to avoid deadlock when seals use both directories.
    let mut directories = [
        config_dir.canonicalize()?,
        secret_store::file_parent(&bundle_path).canonicalize()?,
    ];
    directories.sort();
    let _first_lock = lock_seal_directory(&directories[0])?;
    let _second_lock = if same_file(&directories[0], &directories[1]) {
        None
    } else {
        Some(lock_seal_directory(&directories[1])?)
    };

    // Resolve the secrets, find their sidecars, and rewrite the config from the
    // same permission-checked snapshot. It can contain inline secrets.
    let original = crate::config::read_secret_config_file(config)
        .with_context(|| format!("failed to load {}", config.display()))?;
    let cfg = Config::from_file_contents(config, original.as_str())
        .with_context(|| format!("failed to load {}", config.display()))?;
    let unresolved: Config = toml::from_str(original.as_str())
        .map_err(|_| anyhow::anyhow!("failed to re-parse {}", config.display()))?;

    let used_host_key = secret_store::host_key_path(host_key);
    let runtime_host_key = secret_store::host_key_path(None);
    let mut retained = vec![config, bundle_path.as_path(), used_host_key.as_path()];
    let absolute_key_reference = unresolved
        .crypto
        .absolute_key
        .as_ref()
        .and_then(SecretSource::file_reference)
        .map(str::to_owned);
    let absolute_key_file = unresolved
        .absolute_key_file()
        .map(|path| secret_store::resolve_path(config_dir, path));
    if let Some(path) = absolute_key_file.as_deref() {
        anyhow::ensure!(
            !same_file(path, &runtime_host_key)
                && !retained.iter().any(|other| same_file(path, other)),
            "the Absolute key file must be separate from the config, sealed bundle and host key"
        );
        retained.push(path);
    }
    let plaintext_sidecars: Vec<_> = unresolved
        .referenced_secret_files()
        .iter()
        .map(|path| secret_store::resolve_path(config_dir, path))
        .collect();
    anyhow::ensure!(
        !same_file(&bundle_path, config)
            && !same_file(&bundle_path, &used_host_key)
            && !same_file(&bundle_path, &runtime_host_key)
            && !plaintext_sidecars
                .iter()
                .any(|path| same_file(&bundle_path, path)),
        "the sealed bundle must be separate from the config, host key and plaintext sidecars"
    );
    let dedicated_sidecar = if remove_generated_sidecar {
        let sidecar = generated_plaintext_sidecar(config, &unresolved, &cfg)
            .context("--remove-generated-sidecar requires the dedicated init-generated plaintext sidecar on Unix")?;
        anyhow::ensure!(
            plaintext_sidecars.len() == 1 && plaintext_sidecars[0] == sidecar.path
                && !retained.iter().any(|keep| same_file(&sidecar.path, keep))
                && !same_file(&sidecar.path, &runtime_host_key),
            "--remove-generated-sidecar requires a single sidecar separate from the config, bundle and keys"
        );
        Some(sidecar)
    } else {
        None
    };
    drop(unresolved);

    // Hold the resolved secrets in Zeroizing so the plaintext base64 is scrubbed
    // when sealing finishes. The Absolute key uses separate file provisioning.
    let secrets: Vec<(&'static str, Zeroizing<String>)> = cfg
        .secret_sources()
        .into_iter()
        .map(|field| {
            (
                field.seal_key,
                Zeroizing::new(field.source.as_b64().to_owned()),
            )
        })
        .collect();

    // Explicit --output may share a bundle with another config. Scope entries
    // to the config's canonical identity so equal field names never replace
    // another config's keys. Existing bare fragments remain readable and are
    // retained when their config migrates to these namespaced references.
    let config_identity = config.canonicalize()?;
    let namespace = format!(
        "config-{:x}",
        Sha256::digest(config_identity.as_os_str().as_encoded_bytes())
    );
    let entries: Vec<(&str, String)> = secrets
        .iter()
        .map(|(field, _)| (*field, format!("{namespace}.{field}")))
        .collect();
    let bundle_ref = sealed_bundle_reference(config_dir, &bundle_path)?;

    // Validate the actual rewritten sources before creating or replacing files.
    // A quoted or dotted key can parse successfully while its old reference
    // still targets a plaintext sidecar that sealing would delete.
    let rewritten = Zeroizing::new(rewrite_secrets_to_sealed(
        original.as_str(),
        &bundle_ref,
        entries
            .iter()
            .map(|(field, entry)| (*field, entry.as_str())),
    ));
    anyhow::ensure!(
        rewritten.len() as u64 <= crate::config::MAX_CONFIG_FILE_BYTES,
        "rewritten config for {} exceeds the config read limit",
        config.display()
    );
    let check: Config = toml::from_str(rewritten.as_str()).map_err(|_| {
        anyhow::anyhow!(
            "rewritten config for {} is not valid TOML",
            config.display()
        )
    })?;
    let fields = check.secret_sources();
    anyhow::ensure!(
        fields.len() == entries.len(),
        "rewriting {} changed the ordinary secret fields",
        config.display()
    );
    let mismatched: Vec<_> = fields
        .iter()
        .zip(&entries)
        .filter_map(|(field, (name, entry))| {
            let actual = field
                .source
                .sealed_reference()
                .map(secret_store::split_fragment);
            let expected = Some((bundle_ref.as_str(), Some(entry.as_str())));
            (field.seal_key != *name || actual != expected).then_some(field.dotted)
        })
        .collect();
    anyhow::ensure!(
        mismatched.is_empty(),
        "could not rewrite these secrets to the expected sealed references in {}: {}. \
         Use simple, unquoted assignments under their TOML tables and retry.",
        config.display(),
        mismatched.join(", ")
    );
    let rewritten_absolute_key = check.crypto.absolute_key.as_ref();
    anyhow::ensure!(
        rewritten_absolute_key.is_some() == absolute_key_reference.is_some()
            && rewritten_absolute_key.and_then(SecretSource::file_reference)
                == absolute_key_reference.as_deref(),
        "rewriting {} changed the independent Absolute key reference",
        config.display()
    );

    // Merge into an existing bundle rather than clobbering it. Inspect the
    // destination under the publication locks before creating a host key.
    let existing_bundle = match fs::symlink_metadata(&bundle_path) {
        Ok(_) => Some(secret_store::read_bundle(&bundle_path).with_context(|| {
            format!(
                "refusing to overwrite unreadable sealed bundle {}",
                bundle_path.display()
            )
        })?),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => {
            return Err(err).with_context(|| format!("failed to inspect {}", bundle_path.display()))
        }
    };
    let host_key_bytes = match secret_store::load_host_key(host_key) {
        Ok(key) => key,
        Err(secret_store::SealError::HostKeyMissing { path }) => {
            anyhow::ensure!(
                existing_bundle.is_none(),
                "cannot re-seal {} without its original host key at {}; restore the original key \
                 before retrying",
                bundle_path.display(),
                path.display()
            );
            match secret_store::create_host_key(host_key) {
                Ok(key) => {
                    println!("Created host keyfile: {}", path.display());
                    key
                }
                Err(secret_store::SealError::HostKeyExists { .. }) => {
                    secret_store::load_host_key(host_key)?
                }
                Err(err) => return Err(err.into()),
            }
        }
        Err(err) => return Err(err.into()),
    };
    // Keep the host key's current buffer protected for the whole seal.
    process_hardening::protect_secret_bytes("cli.seal.host_key", host_key_bytes.as_slice());

    let mut bundle = existing_bundle.unwrap_or_default();
    secret_store::seal_into(
        &mut bundle,
        &host_key_bytes,
        entries
            .iter()
            .zip(&secrets)
            .map(|((_, entry), (_, value))| (entry.as_str(), value.as_str())),
    )
    .with_context(|| {
        format!(
            "cannot re-seal {}: an entry retained from the existing bundle does not open \
             under this host key, so its rollback protection cannot be preserved across \
             the bundle-id rotation. Re-seal the config that owns it (with its host key) \
             or use --output to write a separate bundle.",
            bundle_path.display()
        )
    })?;
    // The bundle is ciphertext, but write it 0600 + O_NOFOLLOW + atomically: the
    // default 0644 would expose salts/nonces/field names and a pre-planted symlink
    // could redirect the write.
    let bundle_text = secret_store::checked_bundle_to_toml(&bundle)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        // Windows cannot flush a read-only handle. Newly created keys are
        // already synchronized through the writable handle used to create them.
        crate::util::fs::open_regular_file(&used_host_key)?
            .sync_all()
            .with_context(|| format!("failed to sync host key {}", used_host_key.display()))?;
        let key_dir = secret_store::file_parent(&used_host_key);
        if let Err(err) = secret_store::sync_dir(key_dir) {
            let metadata = fs::metadata(key_dir)?;
            let euid = rustix::process::geteuid().as_raw();
            // A trusted key directory can allow lookup without allowing this
            // process to publish keys. That key is already provisioned.
            let can_publish = euid == 0 || (metadata.uid() == euid && metadata.mode() & 0o200 != 0);
            if err.kind() != std::io::ErrorKind::PermissionDenied || can_publish {
                return Err(err).with_context(|| {
                    format!(
                        "failed to sync the directory for {}",
                        used_host_key.display()
                    )
                });
            }
        }
    }
    write_secret_file_overwrite(&bundle_path, &bundle_text)?;
    let persisted = secret_store::read_bundle(&bundle_path)?;
    anyhow::ensure!(
        secret_store::bundle_to_toml(&persisted) == bundle_text,
        "sealed bundle changed while verifying {}",
        bundle_path.display()
    );
    let persisted_key = secret_store::load_host_key(host_key)?;
    for ((_, entry), (_, expected)) in entries.iter().zip(&secrets) {
        let opened = secret_store::open_bundle_entry(&persisted, &persisted_key, entry)?;
        anyhow::ensure!(
            opened.as_str() == expected.as_str(),
            "sealed secret verification failed for {entry}"
        );
    }
    write_secret_file_overwrite(config, rewritten.as_str())?;
    let installed = crate::config::read_secret_config_file(config)?;
    anyhow::ensure!(
        installed.as_str() == rewritten.as_str(),
        "sealed config changed while verifying {}",
        config.display()
    );

    println!(
        "Sealed {} secret(s) into {}",
        secrets.len(),
        bundle_path.display()
    );
    println!(
        "Rewrote {} to reference the sealed bundle.",
        config.display()
    );
    if let Some(sidecar) = dedicated_sidecar {
        let path = sidecar.path;
        anyhow::ensure!(
            sidecar_identity(&path).ok().flatten() == Some(sidecar.identity)
                && crate::config::read_secret_config_file(&path)
                    .is_ok_and(|current| current.as_str() == sidecar.contents.as_str()),
            "the sealed config was verified, but plaintext sidecar {} changed before removal",
            path.display()
        );
        fs::remove_file(&path).with_context(|| {
            format!(
                "the sealed config was verified, but could not remove plaintext sidecar {}; remove it manually after checking its references",
                path.display()
            )
        })?;
        secret_store::sync_dir(secret_store::file_parent(&path)).with_context(|| {
            format!(
                "the sealed config was verified, but could not sync removal of plaintext sidecar {}",
                path.display()
            )
        })?;
        println!("Removed plaintext secret sidecar: {}", path.display());
    } else {
        for path in &plaintext_sidecars {
            eprintln!(
                "WARNING: retained plaintext secret sidecar {}; remove it only after confirming no config uses it.",
                path.display()
            );
        }
    }

    // Warn if the host key lives somewhere the runtime won't look: `plx seal
    // --host-key <custom>` records the path nowhere, so the server would fail to
    // start with a sealed config unless PARALLAX_HOST_KEY_FILE points operators
    // back at it.
    let host_key_discoverable = match (
        used_host_key.canonicalize(),
        runtime_host_key.canonicalize(),
    ) {
        (Ok(used), Ok(runtime)) => used == runtime,
        _ => used_host_key == runtime_host_key,
    };
    if !host_key_discoverable {
        println!(
            "WARNING: the host keyfile is at {used}, but at runtime ParallaX looks for it at \
             $PARALLAX_HOST_KEY_FILE or {default}. Set PARALLAX_HOST_KEY_FILE={used} in the \
             service environment, or loading this sealed config will fail.",
            used = used_host_key.display(),
            default = secret_store::DEFAULT_HOST_KEY_PATH,
        );
    }

    println!(
        "The host keyfile stays on THIS machine only; the config and bundle cannot be \
         used elsewhere without it."
    );
    Ok(())
}

fn lock_seal_directory(dir: &Path) -> anyhow::Result<fs::File> {
    #[cfg(unix)]
    let file = fs::File::open(dir);
    #[cfg(not(unix))]
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join(".parallax-seal.lock"));
    let file = file.with_context(|| format!("failed to open a seal lock in {}", dir.display()))?;
    file.lock()
        .with_context(|| format!("failed to lock {} for sealing", dir.display()))?;
    Ok(file)
}

struct GeneratedSidecar {
    path: PathBuf,
    identity: (u64, u64),
    contents: Zeroizing<String>,
}

/// Recognize the dedicated file written by `init` for this config's default
/// name. Custom references, files with unconsumed values and aliases stay on disk.
#[cfg(unix)]
fn generated_plaintext_sidecar(
    config: &Path,
    unresolved: &Config,
    resolved: &Config,
) -> Option<GeneratedSidecar> {
    let (config_name, secret_name) = match unresolved.mode {
        Mode::Server => ("parallax.server.toml", SERVER_SECRETS_FILE),
        Mode::Client => ("parallax.client.toml", CLIENT_SECRETS_FILE),
    };
    if config.file_name()? != config_name {
        return None;
    }
    for field in unresolved.secret_sources() {
        let (path, fragment) = secret_store::split_fragment(field.source.file_reference()?);
        if path != secret_name || fragment != Some(field.seal_key) {
            return None;
        }
    }
    let path = secret_store::file_parent(config).join(secret_name);
    let identity = sidecar_identity(&path).ok().flatten()?;
    let actual = crate::config::read_secret_config_file(&path).ok()?;
    let psk = resolved.crypto.psk.as_b64();
    let expected = match resolved.mode {
        Mode::Server => {
            let server = resolved.server.as_ref()?;
            render_server_secrets(
                psk,
                server.private_key.as_b64(),
                server.identity_secret_key.as_b64(),
            )
        }
        Mode::Client => render_client_secrets(psk),
    };
    (actual.as_str() == expected.as_str()).then_some(GeneratedSidecar {
        path,
        identity,
        contents: actual,
    })
}

#[cfg(not(unix))]
fn generated_plaintext_sidecar(_: &Path, _: &Config, _: &Config) -> Option<GeneratedSidecar> {
    None
}

fn sidecar_identity(_path: &Path) -> std::io::Result<Option<(u64, u64)>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = fs::symlink_metadata(_path)?;
        Ok((metadata.is_file() && metadata.nlink() == 1).then(|| (metadata.dev(), metadata.ino())))
    }
    #[cfg(not(unix))]
    Ok(None)
}

/// Build the reference a sealed config should use to find its bundle. A relative
/// reference resolves against the config's own directory, so when the bundle sits
/// next to the config we store just its file name (portable). When `--output`
/// puts the bundle in another directory we store its absolute path, otherwise the
/// directory component would be lost and the config would fail to load.
fn sealed_bundle_reference(config_dir: &Path, bundle_path: &Path) -> anyhow::Result<String> {
    let file_name = bundle_path
        .file_name()
        .and_then(|name| name.to_str())
        .context("sealed bundle output path has no file name")?;
    let bundle_dir = bundle_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .canonicalize()
        .with_context(|| format!("failed to resolve directory for {}", bundle_path.display()))?;
    if bundle_dir == config_dir.canonicalize()? {
        return Ok(file_name.to_owned());
    }
    bundle_dir
        .join(file_name)
        .to_str()
        .map(str::to_owned)
        .context("sealed bundle output path must be valid UTF-8")
}

/// Rewrite each named secret assignment line to a `{ sealed = "<bundle>#<entry>" }`
/// reference, preserving the rest of the file (comments, formatting, ordering).
/// Matches bare assignment keys. The caller verifies the resulting sources.
fn rewrite_secrets_to_sealed<'a>(
    original: &str,
    bundle_name: &str,
    fields: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> String {
    let targets: Vec<(&str, &str)> = fields.into_iter().collect();
    let mut out = String::with_capacity(original.len());
    for line in original.lines() {
        let trimmed = line.trim_start();
        let indent = &line[..line.len() - trimmed.len()];
        let mut replaced = false;
        for (field, entry) in &targets {
            // Match `psk = ...` / `private_key= ...` etc. at the start of the
            // logical assignment (after indentation), not as a substring.
            if let Some(rest) = trimmed.strip_prefix(field) {
                let rest = rest.trim_start();
                if rest.starts_with('=') {
                    // Escape the reference as a TOML basic string: an absolute
                    // --output path may legally contain `"`, `\`, or control
                    // bytes, which raw interpolation would turn into broken TOML.
                    let value = toml_basic_string(&format!("{bundle_name}#{entry}"));
                    out.push_str(indent);
                    out.push_str(field);
                    out.push_str(" = { sealed = ");
                    out.push_str(&value);
                    out.push_str(" }");
                    out.push('\n');
                    replaced = true;
                    break;
                }
            }
        }
        if !replaced {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

fn prepare_long_lived_process() {
    process_hardening::harden_current_process();
    bump_nofile_soft_limit();
}

fn load_config(config: &Path) -> anyhow::Result<Config> {
    Config::load(config).with_context(|| format!("failed to load {}", config.display()))
}

fn probe_target(
    dest: Option<String>,
    config: &Path,
) -> anyhow::Result<(probe::ProbeTarget, String)> {
    match dest {
        Some(dest) => {
            let target = probe::ProbeTarget::parse(&dest)?;
            let sni = target.host.clone();
            Ok((target, sni))
        }
        None => {
            let cfg = load_config(config)?;
            Ok(probe::target_from_config(&cfg)?)
        }
    }
}

fn print_config_template(
    server_listen: &str,
    client_listen: &str,
    server_addr: &str,
    fallback_addr: &str,
    sni: &str,
) -> anyhow::Result<()> {
    let generated = generate_config_template(
        server_listen,
        client_listen,
        server_addr,
        fallback_addr,
        sni,
    )?;
    println!(
        "# ===== server parallax.toml =====\n{}# ===== client parallax.toml =====\n{}",
        generated.server.as_str(),
        generated.client.as_str(),
    );
    Ok(())
}

struct GeneratedConfig {
    server: Zeroizing<String>,
    client: Zeroizing<String>,
}

fn toml_basic_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\u{08}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{0c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            ch if ch <= '\u{1f}' || ch == '\u{7f}' => {
                write!(&mut out, "\\u{:04X}", ch as u32).expect("writing to a String cannot fail");
            }
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn generate_config_template(
    server_listen: &str,
    client_listen: &str,
    server_addr: &str,
    fallback_addr: &str,
    sni: &str,
) -> anyhow::Result<GeneratedConfig> {
    let forwarding = InitForwardingPolicy::Allowlist(AllowedTarget::default_web_targets());
    Ok(render_inline_config(
        server_listen,
        client_listen,
        server_addr,
        fallback_addr,
        sni,
        &generate_init_key_material(None)?,
        PqMode::Legacy,
        &forwarding,
    ))
}

#[allow(clippy::too_many_arguments)]
fn render_inline_config(
    server_listen: &str,
    client_listen: &str,
    server_addr: &str,
    fallback_addr: &str,
    sni: &str,
    km: &InitKeyMaterial,
    pq_mode: PqMode,
    forwarding: &InitForwardingPolicy,
) -> GeneratedConfig {
    let psk = Zeroizing::new(toml_basic_string(&km.psk));
    let private = Zeroizing::new(toml_basic_string(&km.server_private));
    let identity_secret = Zeroizing::new(toml_basic_string(&km.identity_secret));
    render_config_pair(
        server_listen,
        client_listen,
        server_addr,
        fallback_addr,
        sni,
        &km.server_public,
        &km.identity_public,
        // Inline variant: each secret is its base64 value, quoted in-place.
        &psk,
        &private,
        &identity_secret,
        &psk,
        pq_mode,
        forwarding,
    )
}

/// Freshly generated key material for `plx init`, shared by both the inline and
/// referenced variants.
struct InitKeyMaterial {
    psk: Zeroizing<String>,
    server_private: Zeroizing<String>,
    server_public: String,
    identity_secret: Zeroizing<String>,
    identity_public: String,
}

fn generate_symmetric_key() -> anyhow::Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0_u8; 32]);
    OsRng
        .try_fill_bytes(key.as_mut())
        .context("obtain randomness from the operating system")?;
    Ok(key)
}

fn generate_init_key_material(slh_keys: Option<slh::KeyPair>) -> anyhow::Result<InitKeyMaterial> {
    let psk = generate_symmetric_key().context("generate the initial PSK")?;
    let server_keys = X25519KeyPair::generate();
    let server_identity_keys = identity::keypair();
    let (identity_public, identity_secret) = if let Some(slh_keys) = slh_keys {
        let mut secret = Zeroizing::new(Vec::with_capacity(
            server_identity_keys.secret.len() + slh_keys.secret.len(),
        ));
        secret.extend_from_slice(&server_identity_keys.secret);
        secret.extend_from_slice(&slh_keys.secret[..]);
        (
            STANDARD.encode([server_identity_keys.public.as_slice(), &slh_keys.public].concat()),
            STANDARD.encode(secret.as_slice()),
        )
    } else {
        (
            STANDARD.encode(&server_identity_keys.public),
            STANDARD.encode(&server_identity_keys.secret),
        )
    };
    Ok(InitKeyMaterial {
        psk: Zeroizing::new(STANDARD.encode(psk.as_slice())),
        server_private: Zeroizing::new(STANDARD.encode(server_keys.private.as_slice())),
        server_public: STANDARD.encode(server_keys.public),
        identity_secret: Zeroizing::new(identity_secret),
        identity_public,
    })
}

/// Render the paired server/client TOML. The secret-bearing lines are the only
/// difference between the inline and referenced `plx init` variants, so each is
/// passed as a full TOML right-hand side (e.g. `"<b64>"` or `{ file = "...#psk" }`).
#[allow(clippy::too_many_arguments)]
fn render_config_pair(
    server_listen: &str,
    client_listen: &str,
    server_addr: &str,
    fallback_addr: &str,
    sni: &str,
    server_public: &str,
    identity_public: &str,
    server_psk_rhs: &str,
    private_key_rhs: &str,
    identity_secret_key_rhs: &str,
    client_psk_rhs: &str,
    pq_mode: PqMode,
    forwarding: &InitForwardingPolicy,
) -> GeneratedConfig {
    let server_listen = toml_basic_string(server_listen);
    let client_listen = toml_basic_string(client_listen);
    let server_addr = toml_basic_string(server_addr);
    let fallback_addr = toml_basic_string(fallback_addr);
    let sni = toml_basic_string(sni);
    let forwarding_line = forwarding.render_server_toml_line();
    let pq_mode_line = match pq_mode {
        PqMode::Legacy => "",
        PqMode::Frodo => "pq_mode = \"fortress\"\n",
        PqMode::High => "pq_mode = \"absolute\"\n",
    };
    let absolute_key_line = if pq_mode == PqMode::High {
        format!("absolute_key = {{ file = \"{ABSOLUTE_SECRETS_FILE}#absolute_key\" }}\n")
    } else {
        String::new()
    };

    let server = Zeroizing::new(format!(
        r#"mode = "server"

[crypto]
psk = {server_psk_rhs}
{absolute_key_line}
[traffic]
min_padding = 0
max_padding = 0
min_delay_ms = 0
max_delay_ms = 0
cover_min_interval_ms = 0
cover_max_interval_ms = 0
max_concurrent_streams = 16

[server]
listen = {server_listen}
fallback_addr = {fallback_addr}
{forwarding_line}{pq_mode_line}private_key = {private_key_rhs}
identity_secret_key = {identity_secret_key_rhs}
replay_cache_path = "{DEFAULT_REPLAY_CACHE_PATH}"
authorized_sni = [{sni}]
strict_tls13 = true
"#
    ));

    let client = Zeroizing::new(format!(
        r#"mode = "client"

[crypto]
psk = {client_psk_rhs}
{absolute_key_line}
[traffic]
min_padding = 0
max_padding = 0
min_delay_ms = 0
max_delay_ms = 0
cover_min_interval_ms = 0
cover_max_interval_ms = 0
max_concurrent_streams = 16

[client]
listen = {client_listen}
server_addr = {server_addr}
{pq_mode_line}sni = {sni}
server_public_key = "{server_public}"
server_identity_public_key = "{identity_public}"
"#
    ));

    GeneratedConfig { server, client }
}

fn write_init_files(output: &Path, generated: &GeneratedConfig) -> anyhow::Result<()> {
    let server_path = output.join("parallax.server.toml");
    let client_path = output.join("parallax.client.toml");
    anyhow::ensure!(
        output.is_dir(),
        "output directory does not exist: {}",
        output.display()
    );
    anyhow::ensure!(
        !server_path.exists() && !client_path.exists(),
        "refusing to overwrite existing config files in {}",
        output.display()
    );

    write_secret_file(&server_path, &generated.server)?;
    if let Err(err) = write_secret_file(&client_path, &generated.client) {
        // Client write failed after the secret-bearing server file was created;
        // best-effort remove the orphan so a later `init` retry isn't blocked.
        let _ = fs::remove_file(&server_path);
        return Err(err);
    }
    println!("Configs written:");
    println!("  server: {}", server_path.display());
    println!("  client: {}", client_path.display());
    println!("Next: upload the server file to the VPS and keep the client file on this machine.");
    // Inline secrets make each config file a bearer credential that a rooted
    // host, backup, or snapshot reads without ever touching /proc — say so
    // loudly on stderr.
    eprintln!(
        "WARNING: --inline-secrets stores plaintext secrets inside the config files. \
         Anyone who can read them at rest (root, backups, disk snapshots) holds a \
         bearer credential for this deployment. After deploying, run \
         `plx seal -c parallax.server.toml` on the VPS to machine-bind the secrets."
    );
    Ok(())
}

fn write_secret_file(path: &Path, contents: &str) -> anyhow::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let mut file = options
        .open(path)
        .with_context(|| format!("failed to create {}", path.display()))?;
    if let Err(err) = file.write_all(contents.as_bytes()) {
        drop(file);
        fs::remove_file(path).with_context(|| {
            format!(
                "failed to clean up {} after write error: {err}",
                path.display()
            )
        })?;
        return Err(err).with_context(|| format!("failed to write {}", path.display()));
    }
    Ok(())
}

/// Overwrite an existing 0600 file in place via a temp-file + atomic rename (used
/// by `plx seal` to rewrite a config and write the bundle). The temp file is
/// created `create_new` + `O_NOFOLLOW` at mode 0600, written and fsynced, then
/// renamed over the target — so a crash or full disk leaves either the old file
/// or the complete new one, never a truncated config, and a pre-planted symlink
/// at the target is replaced rather than followed.
fn write_secret_file_overwrite(path: &Path, contents: &str) -> anyhow::Result<()> {
    let parent = secret_store::file_parent(path);
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .with_context(|| format!("path has no file name: {}", path.display()))?;
    // Temp lives in the SAME directory so the rename is atomic (same filesystem).
    let tmp = parent.join(format!(".{file_name}.{:016x}.tmp", OsRng.next_u64()));

    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }

    let mut file = options
        .open(&tmp)
        .with_context(|| format!("failed to create {}", tmp.display()))?;
    let write = (|| -> anyhow::Result<()> {
        file.write_all(contents.as_bytes())
            .with_context(|| format!("failed to write {}", tmp.display()))?;
        file.sync_all()
            .with_context(|| format!("failed to fsync {}", tmp.display()))?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(anyhow::Error::new(err)
            .context(format!("failed to atomically replace {}", path.display())));
    }
    secret_store::sync_dir(parent)
        .with_context(|| format!("failed to sync the directory for {}", path.display()))
}

/// Config files plus the separate secret sidecars they reference (leak-safe
/// default for `plx init`).
struct ReferencedConfig {
    server: Zeroizing<String>,
    client: Zeroizing<String>,
    server_secrets: Zeroizing<String>,
    client_secrets: Zeroizing<String>,
}

const SERVER_SECRETS_FILE: &str = "parallax.server.secrets.toml";
const CLIENT_SECRETS_FILE: &str = "parallax.client.secrets.toml";
const ABSOLUTE_SECRETS_FILE: &str = "parallax.absolute.secrets.toml";

/// Build paired configs whose secrets live in separate 0600 sidecar files that
/// the configs only reference. A leaked config alone is then not a credential.
#[allow(clippy::too_many_arguments)]
fn generate_referenced_config(
    server_listen: &str,
    client_listen: &str,
    server_addr: &str,
    fallback_addr: &str,
    sni: &str,
    km: &InitKeyMaterial,
    pq_mode: PqMode,
    forwarding: &InitForwardingPolicy,
) -> ReferencedConfig {
    let GeneratedConfig { server, client } = render_config_pair(
        server_listen,
        client_listen,
        server_addr,
        fallback_addr,
        sni,
        &km.server_public,
        &km.identity_public,
        // Referenced variant: each secret is a `{ file = "...#field" }` pointer
        // into the sidecar, so the config alone is not a bearer credential.
        &format!(r#"{{ file = "{SERVER_SECRETS_FILE}#psk" }}"#),
        &format!(r#"{{ file = "{SERVER_SECRETS_FILE}#private_key" }}"#),
        &format!(r#"{{ file = "{SERVER_SECRETS_FILE}#identity_secret_key" }}"#),
        &format!(r#"{{ file = "{CLIENT_SECRETS_FILE}#psk" }}"#),
        pq_mode,
        forwarding,
    );

    let server_secrets = render_server_secrets(&km.psk, &km.server_private, &km.identity_secret);
    let client_secrets = render_client_secrets(&km.psk);
    ReferencedConfig {
        server,
        client,
        server_secrets,
        client_secrets,
    }
}

fn render_server_secrets(psk: &str, private_key: &str, identity_secret: &str) -> Zeroizing<String> {
    Zeroizing::new(format!(
        "# ParallaX SERVER secrets — SENSITIVE. Keep mode 0600. Never commit, never paste.\n\
         psk = \"{psk}\"\n\
         private_key = \"{private_key}\"\n\
         identity_secret_key = \"{identity_secret}\"\n",
    ))
}

fn render_client_secrets(psk: &str) -> Zeroizing<String> {
    Zeroizing::new(format!(
        "# ParallaX CLIENT secrets — SENSITIVE. Keep mode 0600. Never commit, never paste.\n\
         psk = \"{psk}\"\n",
    ))
}

fn write_referenced_init_files(output: &Path, generated: &ReferencedConfig) -> anyhow::Result<()> {
    let files = [
        (output.join("parallax.server.toml"), &generated.server),
        (output.join("parallax.client.toml"), &generated.client),
        (output.join(SERVER_SECRETS_FILE), &generated.server_secrets),
        (output.join(CLIENT_SECRETS_FILE), &generated.client_secrets),
    ];
    anyhow::ensure!(
        output.is_dir(),
        "output directory does not exist: {}",
        output.display()
    );
    for (path, _) in &files {
        anyhow::ensure!(
            !path.exists(),
            "refusing to overwrite existing file in {}: {}",
            output.display(),
            path.display()
        );
    }

    let mut written: Vec<&Path> = Vec::new();
    for (path, contents) in &files {
        if let Err(err) = write_secret_file(path, contents) {
            // Roll back any partial set so a retry isn't blocked by orphans.
            for done in &written {
                let _ = fs::remove_file(done);
            }
            return Err(err);
        }
        written.push(path);
    }

    println!("Configs written (secrets kept in separate 0600 sidecar files):");
    println!("  server: {}", files[0].0.display());
    println!("  client: {}", files[1].0.display());
    println!("  server secrets: {}", files[2].0.display());
    println!("  client secrets: {}", files[3].0.display());
    println!(
        "Next: upload BOTH parallax.server.toml and {SERVER_SECRETS_FILE} to the VPS (same \
         directory), and keep the client files on this machine. Add *.secrets.toml to .gitignore."
    );
    println!(
        "Tip: on the VPS, run `plx seal -c parallax.server.toml` to machine-bind the secrets. \
         Add --remove-generated-sidecar only if this config is the sidecar's sole consumer."
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // `seal`/`Config::load` resolution of a sealed reference reads the global
    // PARALLAX_HOST_KEY_FILE env var. Serialize the tests that set it so the
    // default parallel runner can't race them against each other.
    static HOST_KEY_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn init_help_and_parse_use_security_profile_names() {
        let help = Cli::try_parse_from(["plx", "init", "--help"])
            .unwrap_err()
            .to_string();
        assert!(help.contains("default: standard"));
        for name in ["standard", "fortress", "absolute"] {
            assert!(help.contains(&format!("- {name}:")));
        }
        for (name, expected) in [
            ("standard", PqMode::Legacy),
            ("fortress", PqMode::Frodo),
            ("absolute", PqMode::High),
            ("Absolute", PqMode::High),
            ("legacy", PqMode::Legacy),
            ("frodo", PqMode::Frodo),
            ("high", PqMode::High),
        ] {
            assert!(matches!(
                Cli::try_parse_from(["plx", "init", "example.com", "--pq-mode", name])
                    .unwrap().command,
                Command::Init { pq_mode, .. } if pq_mode == expected
            ));
        }
    }

    // Fixture data only. Production imports the operator's physical TRNG capture verbatim.
    const ENTROPY_FIXTURE: [u8; 32] = [
        0x37, 0x8c, 0x69, 0x00, 0xf2, 0x53, 0x10, 0x2d, 0x6a, 0xff, 0xe7, 0xb1, 0x87, 0x0a, 0x97,
        0x71, 0x28, 0x41, 0xdb, 0x3e, 0x85, 0x18, 0x2e, 0x05, 0x49, 0x99, 0xb8, 0xe0, 0x22, 0x5c,
        0xed, 0x70,
    ];

    fn write_entropy_fixture(path: &Path, entropy: &[u8]) {
        fs::write(path, entropy).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    fn write_absolute_key_fixture(output: &Path) {
        let entropy_file = output.with_file_name("entropy.raw");
        write_entropy_fixture(&entropy_file, &ENTROPY_FIXTURE);
        import_absolute_key(&entropy_file, output).unwrap();
    }

    #[cfg(unix)]
    fn absolute_fixture_dir() -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt;

        tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap()
    }

    #[test]
    fn absolute_import_requires_explicit_hardware_entropy() {
        for command in ["import-absolute-key", "keygen-absolute"] {
            assert!(Cli::try_parse_from(["plx", command, "--output", "absolute.toml"]).is_err());
            assert!(matches!(
                Cli::try_parse_from([
                    "plx", command, "--entropy-file", "entropy.raw", "--output", "absolute.toml"
                ]).unwrap().command,
                Command::ImportAbsoluteKey { entropy_file, output }
                    if entropy_file == Path::new("entropy.raw")
                        && output == Path::new("absolute.toml")
            ));
        }
    }

    #[test]
    fn absolute_import_preserves_binary_entropy_and_writes_owner_only_toml() {
        let dir = tempfile::tempdir().unwrap();
        let entropy_file = dir.path().join("entropy.raw");
        let first = dir.path().join(ABSOLUTE_SECRETS_FILE);
        let second = dir.path().join("second.toml");
        write_entropy_fixture(&entropy_file, &ENTROPY_FIXTURE);
        import_absolute_key(&entropy_file, &first).unwrap();
        let first_record = fs::read_to_string(&first).unwrap();
        let parsed: toml::Table = toml::from_str(&first_record).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed["entropy_source"].as_str(), Some("physical-trng"));
        let secret = parsed["absolute_key"].as_str().unwrap();
        assert_eq!(STANDARD.decode(secret).unwrap(), ENTROPY_FIXTURE);
        assert!(import_absolute_key(&entropy_file, &first).is_err());
        assert!(fs::read_to_string(&first).unwrap() == first_record);
        import_absolute_key(&entropy_file, &second).unwrap();
        assert!(fs::read_to_string(second).unwrap() == first_record);
        assert!(import_absolute_key(&entropy_file, &entropy_file).is_err());
        assert_eq!(fs::read(entropy_file).unwrap(), ENTROPY_FIXTURE);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&first).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn absolute_import_rejects_short_long_and_weak_entropy_without_creating_output() {
        let dir = tempfile::tempdir().unwrap();
        let entropy_file = dir.path().join("entropy.raw");
        let output = dir.path().join(ABSOLUTE_SECRETS_FILE);
        for entropy in [
            &ENTROPY_FIXTURE[..31],
            &[ENTROPY_FIXTURE.as_slice(), &[0x5b]].concat(),
            &[0x70; 32],
        ] {
            write_entropy_fixture(&entropy_file, entropy);
            assert!(import_absolute_key(&entropy_file, &output).is_err());
            assert!(!output.exists());
        }
    }

    #[test]
    fn absolute_init_writes_key_references_without_generating_the_key_file() {
        for inline_secrets in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            write_init_config(
                "example.com",
                "203.0.113.10:443",
                "127.0.0.1:0",
                "127.0.0.1:1080",
                dir.path(),
                InitOptions {
                    inline_secrets,
                    pq_mode: PqMode::High,
                    ..InitOptions::default()
                },
            )
            .unwrap();
            assert!(!dir.path().join(ABSOLUTE_SECRETS_FILE).exists());
            for role in ["client", "server"] {
                let path = dir.path().join(format!("parallax.{role}.toml"));
                let text = fs::read_to_string(&path).unwrap();
                let config: toml::Table = toml::from_str(&text).unwrap();
                assert_eq!(config[role]["pq_mode"].as_str(), Some("absolute"));
                assert_eq!(
                    config["crypto"]["absolute_key"]["file"].as_str(),
                    Some("parallax.absolute.secrets.toml#absolute_key")
                );
                assert!(Config::load(&path).is_err());
            }
        }
    }

    #[test]
    fn generated_templates_validate_and_share_key_material() {
        let generated = generate_config_template(
            "0.0.0.0:443",
            "127.0.0.1:1080",
            "203.0.113.10:443",
            "cloudflare.com:443",
            "cloudflare.com",
        )
        .unwrap();

        let server = toml::from_str::<Config>(&generated.server).unwrap();
        let client = toml::from_str::<Config>(&generated.client).unwrap();

        server.validate().unwrap();
        client.validate().unwrap();
        assert_eq!(server.mode, crate::config::Mode::Server);
        assert_eq!(client.mode, crate::config::Mode::Client);
        assert_eq!(server.crypto.psk.as_b64(), client.crypto.psk.as_b64());

        let server_cfg = server.server.as_ref().unwrap();
        let client_cfg = client.client.as_ref().unwrap();
        let server_private = crate::config::decode_key32_secret(
            "server.private_key",
            server_cfg.private_key.as_b64(),
        )
        .unwrap();
        let server_public =
            crate::config::decode_key32("client.server_public_key", &client_cfg.server_public_key)
                .unwrap();

        assert_eq!(
            crate::crypto::session::x25519_public_from_private(&server_private),
            server_public
        );
        assert_eq!(server_cfg.fallback_addr, "cloudflare.com:443");
        assert_eq!(
            server_cfg.authorized_sni,
            vec![String::from("cloudflare.com")]
        );
        assert_eq!(
            server_cfg.replay_cache_path,
            PathBuf::from(DEFAULT_REPLAY_CACHE_PATH)
        );
        assert_eq!(client_cfg.server_addr, "203.0.113.10:443");
        assert_eq!(client_cfg.sni, "cloudflare.com");
    }

    #[test]
    fn generated_templates_escape_toml_string_values() {
        let fallback_addr = "fallback.example:443\"\ndata_target = \"127.0.0.1:25";
        let sni = "safe.example\", \"extra.example";
        let generated = generate_config_template(
            "0.0.0.0:443",
            "127.0.0.1:1080",
            "203.0.113.10:443",
            fallback_addr,
            sni,
        )
        .unwrap();

        let server = toml::from_str::<toml::Value>(&generated.server).unwrap();
        let server_table = server["server"].as_table().unwrap();
        assert_eq!(server_table["fallback_addr"].as_str(), Some(fallback_addr));
        assert!(server_table.get("data_target").is_none());

        let authorized_sni = server_table["authorized_sni"].as_array().unwrap();
        assert_eq!(authorized_sni.len(), 1);
        assert_eq!(authorized_sni[0].as_str(), Some(sni));

        let client = toml::from_str::<toml::Value>(&generated.client).unwrap();
        assert_eq!(client["client"]["sni"].as_str(), Some(sni));
    }

    #[test]
    fn init_files_refuse_to_overwrite_existing_config() {
        let dir = tempfile::tempdir().unwrap();
        let server_path = dir.path().join("parallax.server.toml");
        fs::write(&server_path, "existing").unwrap();
        let generated = GeneratedConfig {
            server: "server".to_owned().into(),
            client: "client".to_owned().into(),
        };

        let err = write_init_files(dir.path(), &generated).unwrap_err();

        assert!(err.to_string().contains("refusing to overwrite"));
        assert_eq!(fs::read_to_string(server_path).unwrap(), "existing");
        assert!(!dir.path().join("parallax.client.toml").exists());
    }

    #[test]
    fn toml_basic_string_escapes_control_and_meta_characters() {
        assert_eq!(toml_basic_string("plain"), "\"plain\"");
        assert_eq!(
            toml_basic_string("tab\there\nand\"quotes\\\u{08}\u{0c}\r"),
            "\"tab\\there\\nand\\\"quotes\\\\\\b\\f\\r\""
        );

        let with_unicode_control = toml_basic_string("abc\u{7f}d\u{1}");
        assert_eq!(with_unicode_control, "\"abc\\u007Fd\\u0001\"");
    }

    #[test]
    fn check_config_returns_error_for_invalid_config_file() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.toml");
        let err = check_config(missing.clone(), false, false).unwrap_err();
        let chain = format!("{:?}", err);
        assert!(chain.contains("failed to load"));
    }

    #[test]
    fn check_config_accepts_valid_template() {
        let dir = tempfile::tempdir().unwrap();
        let generated = generate_config_template(
            "127.0.0.1:0",
            "127.0.0.1:1080",
            "example.com:443",
            "example.com:443",
            "example.com",
        )
        .unwrap();
        let server_path = dir.path().join("parallax.server.toml");
        fs::write(&server_path, &generated.server).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&server_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        check_config(server_path, false, true).unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn check_config_warns_but_succeeds_on_unwritable_replay_dir() {
        use std::os::unix::fs::PermissionsExt;
        // Root bypasses DAC write checks, so the unwritable-dir path can't be
        // exercised as root.
        if rustix::process::geteuid().is_root() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let ro = dir.path().join("readonly");
        fs::create_dir(&ro).unwrap();
        fs::set_permissions(&ro, fs::Permissions::from_mode(0o500)).unwrap();

        let generated = generate_config_template(
            "127.0.0.1:0",
            "127.0.0.1:1080",
            "example.com:443",
            "example.com:443",
            "example.com",
        )
        .unwrap();
        // Point the server's replay cache at a file under the read-only dir by
        // rewriting the template's default path line (an absolute path is used
        // verbatim, so no config-relative resolution applies).
        let replacement = format!(
            "replay_cache_path = {:?}",
            ro.join("replay.cache").to_string_lossy()
        );
        let server_toml = generated.server.replace(
            &format!("replay_cache_path = \"{DEFAULT_REPLAY_CACHE_PATH}\""),
            &replacement,
        );
        assert!(
            server_toml.contains(&replacement),
            "template replay_cache_path line must be rewritten"
        );
        let server_path = dir.path().join("parallax.server.toml");
        fs::write(&server_path, &server_toml).unwrap();
        fs::set_permissions(&server_path, fs::Permissions::from_mode(0o600)).unwrap();

        // The unwritable replay dir is a warning, not a hard failure.
        check_config(server_path, false, false).unwrap();

        fs::set_permissions(&ro, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn crypto_self_test_round_trips() {
        crypto_self_test().unwrap();
    }

    #[test]
    fn run_benchmark_quick_text_and_json() {
        run_benchmark(true, false).unwrap();
        run_benchmark(true, true).unwrap();
    }

    #[test]
    fn probe_target_uses_explicit_dest_string() {
        let (target, sni) = probe_target(
            Some("example.com:8443".to_owned()),
            Path::new("/does/not/exist"),
        )
        .unwrap();
        assert_eq!(target.host, "example.com");
        assert_eq!(target.port, 8443);
        assert_eq!(sni, "example.com");
    }

    #[test]
    fn probe_target_falls_back_to_config_when_dest_missing() {
        let dir = tempfile::tempdir().unwrap();
        let generated = generate_config_template(
            "127.0.0.1:0",
            "127.0.0.1:1080",
            "203.0.113.10:443",
            "cloudflare.com:443",
            "cloudflare.com",
        )
        .unwrap();
        let client_path = dir.path().join("parallax.client.toml");
        fs::write(&client_path, &generated.client).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&client_path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let (target, sni) = probe_target(None, &client_path).unwrap();
        assert_eq!(target.host, "cloudflare.com");
        assert_eq!(target.port, 443);
        assert_eq!(sni, "cloudflare.com");
    }

    #[test]
    fn write_init_config_creates_paired_files_for_dest() {
        let dir = tempfile::tempdir().unwrap();
        write_init_config(
            "example.com",
            "203.0.113.10:443",
            "0.0.0.0:443",
            "127.0.0.1:1080",
            dir.path(),
            InitOptions {
                inline_secrets: true,
                pq_mode: PqMode::Frodo,
                ..InitOptions::default()
            },
        )
        .unwrap();
        let server_path = dir.path().join("parallax.server.toml");
        let client_path = dir.path().join("parallax.client.toml");
        assert!(server_path.exists());
        assert!(client_path.exists());

        let server_text = fs::read_to_string(&server_path).unwrap();
        assert!(server_text.contains("pq_mode = \"fortress\""));
        let server: Config = toml::from_str(&server_text).unwrap();
        server.validate().unwrap();
        let client: Config = toml::from_str(&fs::read_to_string(&client_path).unwrap()).unwrap();
        client.validate().unwrap();
        assert!(!server.udp.enabled && !client.udp.enabled);
        let client = client.client.unwrap();
        let server = server.server.unwrap();
        assert_eq!(client.server_addr, "203.0.113.10:443");
        assert_eq!(client.pq_mode, PqMode::Frodo);
        assert_eq!(server.authorized_sni, vec![String::from("example.com")]);
        assert_eq!(server.pq_mode, PqMode::Frodo);
    }

    #[test]
    fn write_init_config_enables_quic_on_both_profiles() {
        for inline_secrets in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            write_init_config(
                "example.com",
                "example.com:8443",
                "[::]:8443",
                "127.0.0.1:1080",
                dir.path(),
                InitOptions {
                    inline_secrets,
                    enable_quic: true,
                    ..InitOptions::default()
                },
            )
            .unwrap();

            let server_path = dir.path().join("parallax.server.toml");
            let client_path = dir.path().join("parallax.client.toml");
            assert!(Config::load(&server_path).unwrap().udp.enabled);
            assert!(Config::load(&client_path).unwrap().udp.enabled);
            check_config(server_path, true, true).unwrap();
            let error = check_config(client_path, true, false).unwrap_err();
            assert!(error
                .to_string()
                .contains("requires a server configuration"));
        }
    }

    #[test]
    fn write_init_config_rejects_malformed_dest() {
        let dir = tempfile::tempdir().unwrap();
        let err = write_init_config(
            "",
            "203.0.113.10:443",
            "0.0.0.0:443",
            "127.0.0.1:1080",
            dir.path(),
            InitOptions {
                inline_secrets: true,
                ..InitOptions::default()
            },
        )
        .unwrap_err();
        assert!(format!("{err:?}").contains("target cannot be empty"));
    }

    #[test]
    fn init_files_require_existing_output_directory() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("does/not/exist");
        let err = write_init_files(
            &missing,
            &GeneratedConfig {
                server: "server".to_owned().into(),
                client: "client".to_owned().into(),
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("output directory does not exist"));
    }

    #[cfg(unix)]
    #[test]
    fn init_files_are_user_only_on_unix() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let generated = generate_config_template(
            "127.0.0.1:0",
            "127.0.0.1:1080",
            "example.com:443",
            "example.com:443",
            "example.com",
        )
        .unwrap();

        write_init_files(dir.path(), &generated).unwrap();

        for name in ["parallax.server.toml", "parallax.client.toml"] {
            let mode = fs::metadata(dir.path().join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let server_path = dir.path().join("parallax.server.toml");
        Config::load(server_path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn referenced_init_splits_secrets_into_sidecars_and_loads() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        write_init_config(
            "example.com",
            "203.0.113.10:443",
            "0.0.0.0:443",
            "127.0.0.1:1080",
            dir.path(),
            InitOptions::default(),
        )
        .unwrap();

        for name in [
            "parallax.server.toml",
            "parallax.client.toml",
            SERVER_SECRETS_FILE,
            CLIENT_SECRETS_FILE,
        ] {
            let path = dir.path().join(name);
            assert!(path.exists(), "missing {name}");
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{name} should be 0600");
        }

        // The config file alone must NOT contain the raw secret bytes.
        let server_text = fs::read_to_string(dir.path().join("parallax.server.toml")).unwrap();
        assert!(server_text.contains("file = \"parallax.server.secrets.toml#psk\""));

        // It loads (resolving the sidecars) and reports no inline secrets.
        let server = Config::load(dir.path().join("parallax.server.toml")).unwrap();
        assert!(server.inline_secret_fields().is_empty());
        let client = Config::load(dir.path().join("parallax.client.toml")).unwrap();
        client.validate().unwrap();

        // Client and server resolve to the SAME shared PSK.
        assert_eq!(server.crypto.psk.as_b64(), client.crypto.psk.as_b64());
    }

    #[cfg(unix)]
    #[test]
    fn seal_round_trips_and_strips_inline_secrets() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let generated = generate_config_template(
            "127.0.0.1:0",
            "127.0.0.1:1080",
            "example.com:443",
            "example.com:443",
            "example.com",
        )
        .unwrap();
        let server_path = dir.path().join("parallax.server.toml");
        fs::write(&server_path, &generated.server).unwrap();
        fs::set_permissions(&server_path, fs::Permissions::from_mode(0o600)).unwrap();

        // Capture an inline secret value so we can prove it is gone post-seal.
        let before = Config::load(&server_path).unwrap();
        let private_b64 = before
            .server
            .as_ref()
            .unwrap()
            .private_key
            .as_b64()
            .to_owned();
        assert!(generated.server.contains(&private_b64));
        assert!(!before.inline_secret_fields().is_empty());

        // Use a temp host keyfile (both seal and runtime read it via the env var).
        let _env_guard = HOST_KEY_ENV_LOCK.lock().unwrap();
        let host_key = dir.path().join("host.key");
        std::env::set_var(crate::secret_store::HOST_KEY_ENV, &host_key);

        seal_config(&server_path, None, None, false).unwrap();

        let bundle_path = dir.path().join("parallax.server.toml.secrets.enc");
        assert!(bundle_path.exists());
        let rewritten = fs::read_to_string(&server_path).unwrap();
        assert!(
            !rewritten.contains(&private_b64),
            "sealed config must not retain the raw private key"
        );
        assert!(rewritten.contains("sealed = \"parallax.server.toml.secrets.enc#config-"));

        // Reload resolves the sealed bundle back to the original secret bytes.
        let after = Config::load(&server_path).unwrap();
        std::env::remove_var(crate::secret_store::HOST_KEY_ENV);
        assert_eq!(
            after.server.as_ref().unwrap().private_key.as_b64(),
            private_b64
        );
        assert!(after.inline_secret_fields().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn reseal_rotates_bundle_id_and_config_still_loads() {
        use std::os::unix::fs::PermissionsExt;

        let _env_guard = HOST_KEY_ENV_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let generated = generate_config_template(
            "127.0.0.1:0",
            "127.0.0.1:1080",
            "example.com:443",
            "example.com:443",
            "example.com",
        )
        .unwrap();
        let server_path = dir.path().join("parallax.server.toml");
        fs::write(&server_path, &generated.server).unwrap();
        fs::set_permissions(&server_path, fs::Permissions::from_mode(0o600)).unwrap();

        let before = Config::load(&server_path).unwrap();
        let psk_b64 = before.crypto.psk.as_b64().to_owned();

        let host_key = dir.path().join("host.key");
        std::env::set_var(crate::secret_store::HOST_KEY_ENV, &host_key);

        seal_config(&server_path, None, None, false).unwrap();
        let bundle_path = dir.path().join("parallax.server.toml.secrets.enc");
        let bundle_id = |path: &Path| -> String {
            let value: toml::Value = toml::from_str(&fs::read_to_string(path).unwrap()).unwrap();
            value["id"].as_str().unwrap().to_owned()
        };
        let first_id = bundle_id(&bundle_path);

        // Re-seal into the SAME bundle: the documented rollback guarantee
        // ("each bundle has a fresh id") requires the id to rotate here, so a
        // superseded entry from the first bundle cannot be spliced back in.
        seal_config(&server_path, None, None, false).unwrap();
        assert_ne!(
            bundle_id(&bundle_path),
            first_id,
            "re-seal must rotate bundle.id"
        );

        // And the re-sealed config still resolves to the original secrets.
        let after = Config::load(&server_path).unwrap();
        std::env::remove_var(crate::secret_store::HOST_KEY_ENV);
        assert_eq!(after.crypto.psk.as_b64(), psk_b64);
    }

    #[cfg(unix)]
    #[test]
    fn seal_keeps_distinct_configs_and_rotations_independent() {
        let _env_guard = HOST_KEY_ENV_LOCK.lock().unwrap();
        for shared_output in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let host_key = dir.path().join("host.key");
            std::env::set_var(crate::secret_store::HOST_KEY_ENV, &host_key);
            let first_path = dir.path().join("first.toml");
            let second_path = dir.path().join("second.toml");
            let bundle_path = dir.path().join("shared.enc");
            let output = shared_output.then_some(bundle_path.as_path());
            let mut expected = Vec::new();
            for path in [&first_path, &second_path] {
                let generated = generate_config_template(
                    "127.0.0.1:0",
                    "127.0.0.1:1080",
                    "example.com:443",
                    "example.com:443",
                    "example.com",
                )
                .unwrap();
                write_secret_file(path, &generated.server).unwrap();
                expected.push(Config::load(path).unwrap());
                seal_config(path, output, None, false).unwrap();
            }
            assert_ne!(
                expected[0].crypto.psk.as_b64(),
                expected[1].crypto.psk.as_b64()
            );
            let assert_secrets = |path: &Path, expected: &Config| {
                let (actual, validated) = Config::load_for_check(path).unwrap();
                assert!(validated);
                for (actual, expected) in actual
                    .secret_sources()
                    .iter()
                    .zip(expected.secret_sources())
                {
                    assert_eq!(actual.source.as_b64(), expected.source.as_b64());
                }
            };
            assert_secrets(&first_path, &expected[0]);
            assert_secrets(&second_path, &expected[1]);

            // Re-sealing and replacing one config's inline keys must preserve
            // the other config, including when --output deliberately shares a bundle.
            seal_config(&first_path, output, None, false).unwrap();
            assert_secrets(&first_path, &expected[0]);
            assert_secrets(&second_path, &expected[1]);
            let rotated = generate_config_template(
                "127.0.0.1:0",
                "127.0.0.1:1080",
                "example.com:443",
                "example.com:443",
                "example.com",
            )
            .unwrap();
            write_secret_file_overwrite(&first_path, &rotated.server).unwrap();
            let rotated = Config::load(&first_path).unwrap();
            seal_config(&first_path, output, None, false).unwrap();
            assert_secrets(&first_path, &rotated);
            assert_secrets(&second_path, &expected[1]);
            if !shared_output {
                assert!(dir.path().join("first.toml.secrets.enc").exists());
                assert!(dir.path().join("second.toml.secrets.enc").exists());
            }
            std::env::remove_var(crate::secret_store::HOST_KEY_ENV);
        }
    }

    #[cfg(unix)]
    #[test]
    fn seal_requires_the_original_key_for_an_existing_bundle() {
        let _env_guard = HOST_KEY_ENV_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first.toml");
        let second = dir.path().join("second.toml");
        let bundle = dir.path().join("shared.enc");
        let host_key = dir.path().join("host.key");
        let backup_key = dir.path().join("backup.key");
        for path in [&first, &second] {
            let generated = generate_config_template(
                "127.0.0.1:0",
                "127.0.0.1:1080",
                "example.com:443",
                "example.com:443",
                "example.com",
            )
            .unwrap();
            write_secret_file(path, &generated.server).unwrap();
        }
        let expected_first = Config::load(&first).unwrap();
        let expected_second = Config::load(&second).unwrap();
        seal_config(&first, Some(&bundle), Some(&host_key), false).unwrap();
        let sealed_first = fs::read(&first).unwrap();
        let inline_second = crate::config::read_secret_config_file(&second).unwrap();
        let sealed_bundle = fs::read(&bundle).unwrap();
        fs::rename(&host_key, &backup_key).unwrap();

        let result = seal_config(&second, Some(&bundle), Some(&host_key), false);
        assert!(result.is_err());
        assert!(!host_key.exists(), "seal created a replacement host key");
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("original host key"));
        assert!(fs::read(&first).unwrap() == sealed_first);
        assert!(
            crate::config::read_secret_config_file(&second)
                .unwrap()
                .as_str()
                == inline_second.as_str()
        );
        assert!(fs::read(&bundle).unwrap() == sealed_bundle);

        fs::rename(&backup_key, &host_key).unwrap();
        seal_config(&second, Some(&bundle), Some(&host_key), false).unwrap();
        std::env::set_var(crate::secret_store::HOST_KEY_ENV, &host_key);
        let actual_first = Config::load(&first);
        let actual_second = Config::load(&second);
        std::env::remove_var(crate::secret_store::HOST_KEY_ENV);
        for (actual, expected) in [
            (actual_first, expected_first),
            (actual_second, expected_second),
        ] {
            for (actual, expected) in actual
                .unwrap()
                .secret_sources()
                .iter()
                .zip(expected.secret_sources())
            {
                assert!(actual.source.as_b64() == expected.source.as_b64());
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn concurrent_seals_keep_every_config_loadable() {
        let _env_guard = HOST_KEY_ENV_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let host_key = dir.path().join("host.key");
        let bundle_path = dir.path().join("shared.enc");
        let mut configs = Vec::new();
        for instance in ["one", "two"] {
            let instance_dir = dir.path().join(instance);
            fs::create_dir(&instance_dir).unwrap();
            let config = instance_dir.join("server.toml");
            let generated = generate_config_template(
                "127.0.0.1:0",
                "127.0.0.1:1080",
                "example.com:443",
                "example.com:443",
                "example.com",
            )
            .unwrap();
            write_secret_file(&config, &generated.server).unwrap();
            configs.push((Config::load(&config).unwrap(), config));
        }

        let start = std::sync::Barrier::new(configs.len());
        std::thread::scope(|scope| {
            for (_, config) in &configs {
                let (start, bundle_path, host_key) = (&start, &bundle_path, &host_key);
                scope.spawn(move || {
                    start.wait();
                    seal_config(config, Some(bundle_path), Some(host_key), false).unwrap();
                });
            }
        });

        std::env::set_var(crate::secret_store::HOST_KEY_ENV, &host_key);
        for (expected, path) in configs {
            let actual = Config::load(path).unwrap();
            for (actual, expected) in actual
                .secret_sources()
                .iter()
                .zip(expected.secret_sources())
            {
                assert!(actual.source.as_b64() == expected.source.as_b64());
            }
        }
        std::env::remove_var(crate::secret_store::HOST_KEY_ENV);
    }

    #[cfg(unix)]
    #[test]
    fn seal_preserves_shared_sidecars_including_the_init_generated_name() {
        let _env_guard = HOST_KEY_ENV_LOCK.lock().unwrap();
        for sidecar_name in [SERVER_SECRETS_FILE, "shared.toml"] {
            let dir = tempfile::tempdir().unwrap();
            write_init_config(
                "example.com",
                "203.0.113.10:443",
                "0.0.0.0:443",
                "127.0.0.1:1080",
                dir.path(),
                InitOptions::default(),
            )
            .unwrap();
            let server = dir.path().join("parallax.server.toml");
            let client = dir.path().join("parallax.client.toml");
            let host_key = dir.path().join("host.key");
            let sidecar = dir.path().join(sidecar_name);
            if sidecar_name != SERVER_SECRETS_FILE {
                fs::rename(dir.path().join(SERVER_SECRETS_FILE), &sidecar).unwrap();
                let original = crate::config::read_secret_config_file(&server).unwrap();
                write_secret_file_overwrite(
                    &server,
                    &original.replace(SERVER_SECRETS_FILE, sidecar_name),
                )
                .unwrap();
                assert!(seal_config(&server, None, Some(&host_key), true).is_err());
            }
            let original = crate::config::read_secret_config_file(&client).unwrap();
            write_secret_file_overwrite(
                &client,
                &original.replace(CLIENT_SECRETS_FILE, sidecar_name),
            )
            .unwrap();
            let expected = Config::load(&client).unwrap();

            seal_config(&server, None, Some(&host_key), false).unwrap();

            assert!(sidecar.is_file());
            let loaded = Config::load(&client).unwrap();
            assert!(loaded.crypto.psk.as_b64() == expected.crypto.psk.as_b64());
        }
    }

    #[cfg(unix)]
    #[test]
    fn seal_migrates_legacy_references_without_changing_their_secrets() {
        let _env_guard = HOST_KEY_ENV_LOCK.lock().unwrap();
        for shared_output in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let host_key = dir.path().join("host.key");
            std::env::set_var(crate::secret_store::HOST_KEY_ENV, &host_key);
            let generated = generate_config_template(
                "127.0.0.1:0",
                "127.0.0.1:1080",
                "example.com:443",
                "example.com:443",
                "example.com",
            )
            .unwrap();
            let before: Config = toml::from_str(&generated.server).unwrap();
            let key = secret_store::create_host_key(None).unwrap();
            let fields = before.secret_sources();
            let legacy = secret_store::seal_all(
                &key,
                fields
                    .iter()
                    .map(|field| (field.seal_key, field.source.as_b64())),
            );
            let legacy_path = dir.path().join("parallax.secrets.enc");
            let legacy_text = secret_store::bundle_to_toml(&legacy);
            write_secret_file(&legacy_path, &legacy_text).unwrap();
            let legacy_config = rewrite_secrets_to_sealed(
                &generated.server,
                "parallax.secrets.enc",
                fields.iter().map(|field| (field.seal_key, field.seal_key)),
            );
            let config_path = dir.path().join("server.toml");
            let other_path = dir.path().join("other.toml");
            write_secret_file(&config_path, &legacy_config).unwrap();
            write_secret_file(&other_path, &legacy_config).unwrap();
            seal_config(
                &config_path,
                shared_output.then_some(legacy_path.as_path()),
                None,
                false,
            )
            .unwrap();
            for path in [&config_path, &other_path] {
                let actual = Config::load(path).unwrap();
                for (actual, expected) in actual.secret_sources().iter().zip(&fields) {
                    assert_eq!(actual.source.as_b64(), expected.source.as_b64());
                }
            }
            if !shared_output {
                assert_eq!(fs::read_to_string(&legacy_path).unwrap(), legacy_text);
            }
            // Rotating the migrated config must not alter a second config
            // that still references the legacy unscoped entries.
            let rotated = generate_config_template(
                "127.0.0.1:0",
                "127.0.0.1:1080",
                "example.com:443",
                "example.com:443",
                "example.com",
            )
            .unwrap();
            write_secret_file_overwrite(&config_path, &rotated.server).unwrap();
            seal_config(
                &config_path,
                shared_output.then_some(legacy_path.as_path()),
                None,
                false,
            )
            .unwrap();
            let other = Config::load(&other_path).unwrap();
            for (actual, expected) in other.secret_sources().iter().zip(&fields) {
                assert_eq!(actual.source.as_b64(), expected.source.as_b64());
            }
            std::env::remove_var(crate::secret_store::HOST_KEY_ENV);
        }
    }

    #[cfg(unix)]
    #[test]
    fn staged_seal_survives_install_and_independent_redeploys() {
        let _env_guard = HOST_KEY_ENV_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let host_key = dir.path().join("host.key");
        std::env::set_var(crate::secret_store::HOST_KEY_ENV, &host_key);
        let mut installed: Vec<(PathBuf, Config)> = Vec::new();
        for deployment in 0..2 {
            for instance in ["one", "two"] {
                // Match deploy-vps: a stable instance-specific staging path,
                // the final basename, and a bundle copied alongside the config.
                let staging = dir.path().join(format!("staging-{instance}"));
                let destination = dir.path().join(instance);
                fs::create_dir_all(&staging).unwrap();
                fs::create_dir_all(&destination).unwrap();
                let staged_config = staging.join("server.toml");
                let staged_bundle = staging.join("server.toml.secrets.enc");
                let final_config = destination.join("server.toml");
                let final_bundle = destination.join("server.toml.secrets.enc");
                if deployment > 0 {
                    fs::copy(&final_bundle, &staged_bundle).unwrap();
                }
                let generated = generate_config_template(
                    "127.0.0.1:0",
                    "127.0.0.1:1080",
                    "example.com:443",
                    "example.com:443",
                    "example.com",
                )
                .unwrap();
                write_secret_file(&staged_config, &generated.server).unwrap();
                let expected = Config::load(&staged_config).unwrap();
                seal_config(&staged_config, None, None, false).unwrap();
                fs::copy(&staged_bundle, &final_bundle).unwrap();
                fs::copy(&staged_config, &final_config).unwrap();
                fs::remove_dir_all(&staging).unwrap();
                installed.retain(|(path, _)| path != &final_config);
                installed.push((final_config, expected));
                for (path, expected) in &installed {
                    let actual = Config::load(path).unwrap();
                    for (actual, expected) in actual
                        .secret_sources()
                        .iter()
                        .zip(expected.secret_sources())
                    {
                        assert_eq!(actual.source.as_b64(), expected.source.as_b64());
                    }
                }
            }
        }
        std::env::remove_var(crate::secret_store::HOST_KEY_ENV);
    }

    #[cfg(unix)]
    #[test]
    fn seal_rejects_unrewritten_file_references_without_touching_files() {
        let _env_guard = HOST_KEY_ENV_LOCK.lock().unwrap();
        let dir = absolute_fixture_dir();
        write_init_config(
            "example.com",
            "203.0.113.10:443",
            "127.0.0.1:0",
            "127.0.0.1:1080",
            dir.path(),
            InitOptions {
                pq_mode: PqMode::High,
                ..InitOptions::default()
            },
        )
        .unwrap();
        let config = dir.path().join("parallax.server.toml");
        let sidecar = dir.path().join(SERVER_SECRETS_FILE);
        let absolute = dir.path().join(ABSOLUTE_SECRETS_FILE);
        let host_key = dir.path().join("host.key");
        let bundle = dir.path().join("custom.enc");
        write_absolute_key_fixture(&absolute);
        let original_config = fs::read_to_string(&config).unwrap();
        let expanded_config: toml::Value = toml::from_str(&original_config).unwrap();
        let original_sidecar = fs::read(&sidecar).unwrap();
        let original_absolute = fs::read(&absolute).unwrap();

        for config_text in [
            original_config.replacen("psk = ", "\"psk\" = ", 1),
            original_config
                .replacen("[crypto]\n", "", 1)
                .replacen("psk = ", "crypto.psk = ", 1)
                .replacen("absolute_key = ", "crypto.absolute_key = ", 1),
            toml::to_string(&expanded_config).unwrap(),
        ] {
            fs::write(&config, &config_text).unwrap();
            assert!(Config::load(&config).is_ok());
            let err = seal_config(&config, Some(&bundle), Some(&host_key), false).unwrap_err();
            assert!(err.to_string().contains("could not rewrite these secrets"));
            assert!(fs::read_to_string(&config).unwrap() == config_text);
            assert!(fs::read(&sidecar).unwrap() == original_sidecar);
            assert!(fs::read(&absolute).unwrap() == original_absolute);
            assert!(!host_key.exists());
            assert!(!bundle.exists());
        }
    }

    #[test]
    fn seal_reference_for_fresh_relative_output_uses_canonical_parent() {
        let dir = tempfile::tempdir_in(".").unwrap();
        let config_dir = dir.path().join("profile");
        fs::create_dir(&config_dir).unwrap();
        let bundle = PathBuf::from(dir.path().file_name().unwrap()).join("bundle.enc");
        assert!(bundle.is_relative() && !bundle.exists());
        assert_eq!(
            PathBuf::from(sealed_bundle_reference(&config_dir, &bundle).unwrap()),
            dir.path().canonicalize().unwrap().join("bundle.enc")
        );
    }

    #[cfg(unix)]
    #[test]
    fn seal_output_in_other_dir_resolves() {
        use std::os::unix::fs::PermissionsExt;

        let _env_guard = HOST_KEY_ENV_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let generated = generate_config_template(
            "127.0.0.1:0",
            "127.0.0.1:1080",
            "example.com:443",
            "example.com:443",
            "example.com",
        )
        .unwrap();
        let server_path = dir.path().join("parallax.server.toml");
        fs::write(&server_path, &generated.server).unwrap();
        fs::set_permissions(&server_path, fs::Permissions::from_mode(0o600)).unwrap();

        let before = Config::load(&server_path).unwrap();
        let psk_b64 = before.crypto.psk.as_b64().to_owned();

        // Seal the bundle into a *different* directory than the config.
        let bundle_dir = dir.path().join("vault");
        fs::create_dir(&bundle_dir).unwrap();
        let bundle_path = bundle_dir.join("parallax.secrets.enc");
        let key_dir = dir.path().join("keys");
        let host_key = key_dir.join("host.key");
        secret_store::create_host_key(Some(&host_key)).unwrap();
        fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o100)).unwrap();
        let result = seal_config(&server_path, Some(&bundle_path), Some(&host_key), false);
        fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o700)).unwrap();
        result.unwrap();

        // The rewritten reference must keep the directory (absolute), not drop it.
        let rewritten = fs::read_to_string(&server_path).unwrap();
        let expected = bundle_path.canonicalize().unwrap();
        assert!(
            rewritten.contains(&format!("{}#config-", expected.display())),
            "sealed reference must retain the bundle directory"
        );

        // And it still resolves back to the original PSK.
        std::env::set_var(crate::secret_store::HOST_KEY_ENV, &host_key);
        let after = Config::load(&server_path).unwrap();
        std::env::remove_var(crate::secret_store::HOST_KEY_ENV);
        assert!(
            after.crypto.psk.as_b64() == psk_b64,
            "the resolved PSK differs"
        );
    }

    #[cfg(unix)]
    #[test]
    fn seal_can_remove_the_init_generated_sidecar_on_request() {
        let _env_guard = HOST_KEY_ENV_LOCK.lock().unwrap();
        let dir = absolute_fixture_dir();
        write_init_config(
            "example.com",
            "203.0.113.10:443",
            "0.0.0.0:443",
            "127.0.0.1:1080",
            dir.path(),
            InitOptions {
                pq_mode: PqMode::High,
                ..InitOptions::default()
            },
        )
        .unwrap();

        let server_path = dir.path().join("parallax.server.toml");
        let sidecar = dir.path().join(SERVER_SECRETS_FILE);
        assert!(sidecar.exists(), "init should write the plaintext sidecar");
        let absolute = dir.path().join(ABSOLUTE_SECRETS_FILE);
        write_absolute_key_fixture(&absolute);
        let original_key = fs::read_to_string(&absolute).unwrap();

        // Capture the resolved secrets so we can prove they survive the round-trip.
        let before = Config::load(&server_path).unwrap();
        let psk_b64 = before.crypto.psk.as_b64().to_owned();
        let server_before = before.server.as_ref().unwrap();
        let private_b64 = server_before.private_key.as_b64();
        let identity_b64 = server_before.identity_secret_key.as_b64();
        assert_eq!(server_before.pq_mode, PqMode::High);

        let alias = dir.path().join("absolute-alias");
        // Keep the package's link count at one so the CLI gets to check the alias.
        std::os::unix::fs::symlink(&absolute, &alias).unwrap();
        let host_key = dir.path().join("host.key");
        assert!(
            seal_config(&server_path, Some(&alias), Some(&host_key), true)
                .unwrap_err()
                .to_string()
                .contains("Absolute key file must be separate")
        );
        assert!(!host_key.exists());
        assert!(seal_config(&server_path, None, Some(&alias), true)
            .unwrap_err()
            .to_string()
            .contains("Absolute key file must be separate"));
        std::env::set_var(crate::secret_store::HOST_KEY_ENV, &alias);
        let seal_result = seal_config(&server_path, None, Some(&host_key), true);
        std::env::remove_var(crate::secret_store::HOST_KEY_ENV);
        assert!(seal_result
            .unwrap_err()
            .to_string()
            .contains("Absolute key file must be separate"));
        assert!(!host_key.exists());
        assert!(fs::read_to_string(&absolute).unwrap() == original_key);
        assert!(fs::read_to_string(&alias).unwrap() == original_key);
        fs::remove_file(alias).unwrap();
        seal_config(&server_path, None, Some(&host_key), true).unwrap();

        // The plaintext sidecar is gone, and the bundle exists in its place.
        assert!(
            !sidecar.exists(),
            "explicit cleanup must remove the dedicated plaintext sidecar"
        );
        assert!(dir.path().join("parallax.server.toml.secrets.enc").exists());

        // The rewritten config references the bundle, with no inline secret bytes.
        let rewritten = fs::read_to_string(&server_path).unwrap();
        assert!(fs::read_to_string(&absolute).unwrap() == original_key);
        assert!(rewritten
            .contains("absolute_key = { file = \"parallax.absolute.secrets.toml#absolute_key\" }"));
        assert!(!rewritten.contains(&psk_b64));
        assert!(!rewritten.contains(private_b64));
        assert!(!rewritten.contains(identity_b64));
        assert!(rewritten.contains("sealed = \"parallax.server.toml.secrets.enc#config-"));

        // It loads and resolves back to the original secret bytes.
        std::env::set_var(crate::secret_store::HOST_KEY_ENV, &host_key);
        let after = Config::load(&server_path).unwrap();
        std::env::remove_var(crate::secret_store::HOST_KEY_ENV);
        assert_eq!(after.crypto.psk.as_b64(), psk_b64);
        let server_after = after.server.as_ref().unwrap();
        assert_eq!(server_after.pq_mode, PqMode::High);
        assert_eq!(server_after.private_key.as_b64(), private_b64);
        assert!(server_after.identity_secret_key.as_b64() == identity_b64);
        assert!(after.inline_secret_fields().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn seal_preserves_host_key_aliases_and_inactive_server_sidecars() {
        use std::os::unix::fs::PermissionsExt;

        let _env_guard = HOST_KEY_ENV_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        write_init_config(
            "example.com",
            "203.0.113.10:443",
            "0.0.0.0:443",
            "127.0.0.1:1080",
            dir.path(),
            InitOptions::default(),
        )
        .unwrap();
        let host_key = dir.path().join("host.key");
        secret_store::create_host_key(Some(&host_key)).unwrap();
        let original_key = fs::read(&host_key).unwrap();
        let alias = dir.path().join("host-alias.key");
        fs::hard_link(&host_key, &alias).unwrap();
        let config = dir.path().join("parallax.client.toml");
        let client_config = fs::read_to_string(&config).unwrap().replace(
            &format!(r#"psk = {{ file = "{CLIENT_SECRETS_FILE}#psk" }}"#),
            r#"psk = { file = "./host-alias.key" }"#,
        );
        let server_config = fs::read_to_string(dir.path().join("parallax.server.toml")).unwrap();
        let (_, server_table) = server_config.split_once("\n[server]\n").unwrap();
        fs::write(
            &config,
            format!("{client_config}\n[server]\n{server_table}"),
        )
        .unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
        let inactive = dir.path().join(SERVER_SECRETS_FILE);
        let inactive_bytes = fs::read(&inactive).unwrap();
        seal_config(&config, None, Some(&host_key), false).unwrap();
        assert_eq!(fs::read(&host_key).unwrap(), original_key);
        assert_eq!(fs::read(&alias).unwrap(), original_key);
        assert_eq!(fs::read(&inactive).unwrap(), inactive_bytes);
        std::env::set_var(crate::secret_store::HOST_KEY_ENV, &host_key);
        assert!(Config::load(&config).is_ok());
        std::env::remove_var(crate::secret_store::HOST_KEY_ENV);
    }

    #[cfg(unix)]
    #[test]
    fn check_degrades_to_structure_only_when_host_key_unavailable() {
        // Regression for P2-9: a sealed config must still be checkable on a machine
        // that lacks the host key. `load_for_check` validates structure + perms and
        // reports secrets_validated=false instead of hard-failing; with the key it
        // validates the secret bytes too.
        use std::os::unix::fs::PermissionsExt;

        let _env_guard = HOST_KEY_ENV_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let generated = generate_config_template(
            "127.0.0.1:0",
            "127.0.0.1:1080",
            "example.com:443",
            "example.com:443",
            "example.com",
        )
        .unwrap();
        let server_path = dir.path().join("parallax.server.toml");
        fs::write(&server_path, &generated.server).unwrap();
        fs::set_permissions(&server_path, fs::Permissions::from_mode(0o600)).unwrap();

        let host_key = dir.path().join("host.key");
        // Seal so the config now references a host-bound bundle.
        std::env::remove_var(crate::secret_store::HOST_KEY_ENV);
        seal_config(&server_path, None, Some(&host_key), false).unwrap();

        // Host key NOT discoverable (env unset, default path absent in tests):
        // check degrades to structure-only and succeeds.
        std::env::remove_var(crate::secret_store::HOST_KEY_ENV);
        let (cfg, secrets_validated) = Config::load_for_check(&server_path).unwrap();
        assert!(
            !secrets_validated,
            "without the host key, secrets must not be validated"
        );
        assert!(cfg.inline_secret_fields().is_empty());
        check_config(server_path.clone(), false, false).unwrap();
        assert!(check_config(server_path.clone(), true, true).is_err());

        // Host key available: the full check resolves and validates the secrets.
        std::env::set_var(crate::secret_store::HOST_KEY_ENV, &host_key);
        let (_cfg, secrets_validated) = Config::load_for_check(&server_path).unwrap();
        assert!(
            secrets_validated,
            "with the host key, secrets must be validated"
        );
        check_config(server_path.clone(), false, true).unwrap();
        fs::set_permissions(&host_key, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            Config::load_for_check(&server_path),
            Err(crate::config::ConfigError::SecretHostKeyPermissions { .. })
        ));
        assert!(check_config(server_path.clone(), false, false).is_err());
        std::env::remove_var(crate::secret_store::HOST_KEY_ENV);
    }

    #[test]
    fn write_init_config_emits_default_web_allowlist_and_supports_overrides() {
        // Default: allowed_targets = ["*:80", "*:443"], no data_target.
        let dir_default = tempfile::tempdir().unwrap();
        write_init_config(
            "example.com",
            "203.0.113.10:443",
            "127.0.0.1:8443",
            "127.0.0.1:1080",
            dir_default.path(),
            InitOptions {
                inline_secrets: true,
                ..Default::default()
            },
        )
        .unwrap();
        let default_cfg = Config::load(dir_default.path().join("parallax.server.toml")).unwrap();
        let default_server = default_cfg.server.as_ref().unwrap();
        assert!(default_server.data_target.is_none());
        assert_eq!(
            default_server.allowed_targets,
            AllowedTarget::default_web_targets()
        );
        assert!(!default_cfg.has_unrestricted_forwarding_target());

        // Fixed --data-target emits data_target and empty allowed_targets.
        let dir_fixed = tempfile::tempdir().unwrap();
        write_init_config(
            "example.com",
            "203.0.113.10:443",
            "127.0.0.1:8443",
            "127.0.0.1:1080",
            dir_fixed.path(),
            InitOptions {
                inline_secrets: true,
                data_target: Some("127.0.0.1:9000".to_owned()),
                ..Default::default()
            },
        )
        .unwrap();
        let fixed_cfg = Config::load(dir_fixed.path().join("parallax.server.toml")).unwrap();
        let fixed_server = fixed_cfg.server.as_ref().unwrap();
        assert_eq!(fixed_server.data_target.as_deref(), Some("127.0.0.1:9000"));
        assert!(fixed_server.allowed_targets.is_empty());

        // Repeatable --allow-target emits exact custom rules.
        let dir_custom = tempfile::tempdir().unwrap();
        write_init_config(
            "example.com",
            "203.0.113.10:443",
            "127.0.0.1:8443",
            "127.0.0.1:1080",
            dir_custom.path(),
            InitOptions {
                inline_secrets: true,
                allow_targets: vec![
                    "api.example.com:443".to_owned(),
                    "*.cdn.example.com:8000-8443".to_owned(),
                ],
                ..Default::default()
            },
        )
        .unwrap();
        let custom_cfg = Config::load(dir_custom.path().join("parallax.server.toml")).unwrap();
        assert_eq!(
            custom_cfg.server.as_ref().unwrap().allowed_targets,
            vec![
                "api.example.com:443".parse::<AllowedTarget>().unwrap(),
                "*.cdn.example.com:8000-8443"
                    .parse::<AllowedTarget>()
                    .unwrap(),
            ]
        );

        // Conflicting CLI flags and invalid rules fail before writing files.
        assert!(Cli::try_parse_from([
            "plx",
            "init",
            "example.com",
            "--data-target",
            "127.0.0.1:9000",
            "--allow-target",
            "*:443",
        ])
        .is_err());
        let dir_bad = tempfile::tempdir().unwrap();
        assert!(write_init_config(
            "example.com",
            "203.0.113.10:443",
            "127.0.0.1:8443",
            "127.0.0.1:1080",
            dir_bad.path(),
            InitOptions {
                inline_secrets: true,
                allow_targets: vec!["not-valid-rule".to_owned()],
                ..Default::default()
            },
        )
        .is_err());
        assert!(!dir_bad.path().join("parallax.server.toml").exists());
    }
}
