//! Authoritative daemon entrypoint for Dvalin (`dvalind`).

use std::collections::BTreeSet;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use dvalin_cas::{LocalCasConfig, LocalNvmeCas};
use dvalin_core::{ActorId, CanonicalPath, CapabilityScope, Permission, RepoId};
use dvalin_proto::v1::Ed25519PublicKey;
use dvalin_server::{
    AuthVerifier, Ed25519Keypair, GcPolicyConfig, ServerState, current_epoch_ms,
    encode_bearer_token, generate_keypair, generate_self_signed_tls, load_rustls_server_config,
    mint_scoped_token, run_online_gc, serve_listener,
};
use dvalin_store::{
    SqliteMetadataStore, SqliteStoreConfig, backup_sqlite_path, restore_sqlite_backup,
};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "dvalind",
    version,
    about = "Dvalin authoritative control plane daemon"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start the HTTP/2 + rustls control plane daemon.
    Serve {
        /// Optional TOML configuration file path.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Listen address (`host:port`).
        #[arg(long)]
        listen: Option<SocketAddr>,
        /// State directory storing `cas/` and `meta.db`.
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Path to PEM-encoded TLS certificate.
        #[arg(long)]
        tls_cert: Option<PathBuf>,
        /// Path to PEM-encoded TLS private key.
        #[arg(long)]
        tls_key: Option<PathBuf>,
        /// Disable TLS and listen over plain HTTP/2 + HTTP/1.1 (loopback/dev only).
        #[arg(long)]
        insecure_http: bool,
        /// Trusted issuer Ed25519 public key (64-char hex or path to keypair JSON).
        #[arg(long = "issuer-key")]
        issuer_keys: Vec<String>,
    },
    /// Generate a new Ed25519 issuer or subject keypair.
    Keygen {
        /// Optional file path to write the generated keypair JSON.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Mint and sign a scoped Ed25519 capability token.
    MintToken {
        /// Issuer Ed25519 secret key (64-char hex or path to keypair JSON).
        #[arg(long)]
        issuer_secret: String,
        /// Issuer actor identity.
        #[arg(long, default_value = "authority:local")]
        issuer: String,
        /// Subject actor identity.
        #[arg(long)]
        subject: String,
        /// Optional subject Ed25519 public key hex (64 chars; defaults to zeroed placeholder).
        #[arg(long)]
        subject_public_key: Option<String>,
        /// Target repository ID.
        #[arg(long)]
        repo: String,
        /// Comma-separated permissions (`read`, `write`, `land`, `worker`, `admin`).
        #[arg(long, value_delimiter = ',')]
        permissions: Vec<String>,
        /// Optional comma-separated canonical path prefixes.
        #[arg(long, value_delimiter = ',')]
        prefixes: Vec<String>,
        /// Token validity duration in seconds.
        #[arg(long, default_value_t = 3600)]
        ttl_secs: u64,
    },
    /// Generate a self-signed TLS certificate and private key in PEM format.
    TlsInit {
        /// Comma-separated hostnames or IP addresses for SANs.
        #[arg(long, value_delimiter = ',', default_values_t = vec!["localhost".to_owned(), "127.0.0.1".to_owned()])]
        hosts: Vec<String>,
        /// Output PEM path for the X.509 certificate.
        #[arg(long, default_value = "dvalind.crt.pem")]
        cert_out: PathBuf,
        /// Output PEM path for the private key.
        #[arg(long, default_value = "dvalind.key.pem")]
        key_out: PathBuf,
    },
    /// Take a verified hot online SQLite WAL snapshot backup from `data-dir/meta.db`.
    Backup {
        /// State directory containing `meta.db`.
        #[arg(long, default_value = ".dvalind")]
        data_dir: PathBuf,
        /// Destination path for the verified SQLite backup file.
        #[arg(long)]
        out: PathBuf,
        /// Emit machine-readable JSON summary.
        #[arg(long)]
        json: bool,
    },
    /// Verify and atomically restore `data-dir/meta.db` from a SQLite backup file.
    Restore {
        /// Source SQLite backup file path.
        #[arg(long)]
        backup: PathBuf,
        /// State directory where `meta.db` will be restored.
        #[arg(long, default_value = ".dvalind")]
        data_dir: PathBuf,
        /// Emit machine-readable JSON summary.
        #[arg(long)]
        json: bool,
    },
    /// Run online mark-and-sweep CAS garbage collection across active repos and Action Cache.
    Gc {
        /// State directory containing `cas/` and `meta.db`.
        #[arg(long, default_value = ".dvalind")]
        data_dir: PathBuf,
        /// Optional Forge Action Cache directory (`<cache-dir>/actions/**/**/*.json`) to pin.
        #[arg(long)]
        cache_dir: Option<PathBuf>,
        /// Minimum age grace window in seconds protecting recent concurrent writes.
        #[arg(long, default_value_t = 3600)]
        min_age_secs: u64,
        /// Number of recent changesets in the SQLite WAL to unconditionally preserve.
        #[arg(long, default_value_t = 64)]
        wal_window: u64,
        /// Report eligible deletions without removing CAS files or evicting hot cache.
        #[arg(long)]
        dry_run: bool,
        /// Optional explicit repository IDs (defaults to auto-discovering all repositories).
        #[arg(long = "repo")]
        repos: Vec<String>,
        /// Emit machine-readable JSON summary.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Default, Deserialize)]
struct ServeConfigFile {
    listen: Option<SocketAddr>,
    data_dir: Option<PathBuf>,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    insecure_http: Option<bool>,
    issuer_keys: Option<Vec<String>>,
}

#[derive(Debug, Serialize, Deserialize)]
struct KeypairFile {
    public_key: String,
    secret_key: String,
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}

fn parse_public_key_spec(spec: &str) -> Result<Ed25519PublicKey> {
    let path = Path::new(spec);
    if path.exists() {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read public key file `{}`", path.display()))?;
        let trimmed = raw.trim();
        if trimmed.starts_with('{') {
            let parsed: KeypairFile = serde_json::from_str(trimmed)
                .with_context(|| format!("invalid keypair JSON in `{}`", path.display()))?;
            return Ed25519PublicKey::from_hex(&parsed.public_key)
                .map_err(|err| anyhow::anyhow!("invalid public_key hex in file: {err}"));
        }
        return Ed25519PublicKey::from_hex(trimmed)
            .map_err(|err| anyhow::anyhow!("invalid public key hex in file: {err}"));
    }
    Ed25519PublicKey::from_hex(spec.trim())
        .map_err(|err| anyhow::anyhow!("invalid public key hex `{spec}`: {err}"))
}

fn parse_secret_key_spec(spec: &str) -> Result<Ed25519Keypair> {
    let path = Path::new(spec);
    if path.exists() {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read secret key file `{}`", path.display()))?;
        let trimmed = raw.trim();
        if trimmed.starts_with('{') {
            let parsed: KeypairFile = serde_json::from_str(trimmed)
                .with_context(|| format!("invalid keypair JSON in `{}`", path.display()))?;
            return Ok(Ed25519Keypair::from_secret_hex(&parsed.secret_key)?);
        }
        return Ok(Ed25519Keypair::from_secret_hex(trimmed)?);
    }
    Ok(Ed25519Keypair::from_secret_hex(spec)?)
}

fn parse_permission(raw: &str) -> Result<Permission> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "read" => Ok(Permission::Read),
        "write" => Ok(Permission::Write),
        "land" => Ok(Permission::Land),
        "worker" => Ok(Permission::Worker),
        "admin" => Ok(Permission::Admin),
        other => bail!("unknown permission `{other}` (expected read, write, land, worker, admin)"),
    }
}

async fn run_serve(
    config_path: Option<PathBuf>,
    listen: Option<SocketAddr>,
    data_dir: Option<PathBuf>,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    insecure_http: bool,
    issuer_keys: Vec<String>,
) -> Result<()> {
    let file_cfg = match config_path {
        Some(path) => {
            let text = fs::read_to_string(&path)
                .with_context(|| format!("failed to read config `{}`", path.display()))?;
            toml::from_str::<ServeConfigFile>(&text)
                .with_context(|| format!("invalid TOML config `{}`", path.display()))?
        }
        None => ServeConfigFile::default(),
    };

    let listen_addr = listen
        .or(file_cfg.listen)
        .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 8443)));
    let data_root = data_dir
        .or(file_cfg.data_dir)
        .unwrap_or_else(|| PathBuf::from(".dvalind"));
    let plain_http = insecure_http || file_cfg.insecure_http.unwrap_or(false);
    let cert_path = tls_cert.or(file_cfg.tls_cert);
    let key_path = tls_key.or(file_cfg.tls_key);

    let cas = Arc::new(LocalNvmeCas::new(LocalCasConfig::new(
        data_root.join("cas"),
    ))?);
    let store = Arc::new(
        SqliteMetadataStore::open(SqliteStoreConfig::new(data_root.join("meta.db"))).await?,
    );

    let mut auth = AuthVerifier::new();
    let all_issuer_specs = file_cfg
        .issuer_keys
        .unwrap_or_default()
        .into_iter()
        .chain(issuer_keys);
    for spec in all_issuer_specs {
        let key = parse_public_key_spec(&spec)?;
        auth.add_issuer(key);
    }

    let tls_cfg = if plain_http {
        None
    } else if let (Some(cert), Some(key)) = (cert_path, key_path) {
        let cert_pem = fs::read(&cert)
            .with_context(|| format!("failed to read TLS cert `{}`", cert.display()))?;
        let key_pem = fs::read(&key)
            .with_context(|| format!("failed to read TLS key `{}`", key.display()))?;
        Some(load_rustls_server_config(&cert_pem, &key_pem)?)
    } else {
        let bundle = generate_self_signed_tls(&["localhost".to_owned(), "127.0.0.1".to_owned()])?;
        Some(load_rustls_server_config(
            bundle.cert_pem.as_bytes(),
            bundle.key_pem.as_bytes(),
        )?)
    };

    let listener = TcpListener::bind(listen_addr).await?;
    let bound = listener.local_addr()?;
    tracing::info!(%bound, tls = tls_cfg.is_some(), "dvalind listening");

    let state = ServerState::new(cas, store, Arc::new(auth));
    serve_listener(listener, tls_cfg, state, async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await?;
    Ok(())
}

fn run_keygen(out: Option<PathBuf>) -> Result<()> {
    let kp = generate_keypair();
    let record = KeypairFile {
        public_key: kp.public_key().to_hex(),
        secret_key: kp.secret_hex(),
    };
    let json = serde_json::to_string_pretty(&record)?;
    if let Some(path) = out {
        fs::write(&path, format!("{json}\n"))
            .with_context(|| format!("failed to write keypair `{}`", path.display()))?;
    }
    println!("{json}");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_mint_token(
    issuer_secret: &str,
    issuer: &str,
    subject: &str,
    subject_public_key: Option<&str>,
    repo: &str,
    permissions: &[String],
    prefixes: &[String],
    ttl_secs: u64,
) -> Result<()> {
    let issuer_kp = parse_secret_key_spec(issuer_secret)?;
    let issuer_id = ActorId::parse(issuer)?;
    let subject_id = ActorId::parse(subject)?;
    let subject_pk = match subject_public_key {
        Some(hex) => Ed25519PublicKey::from_hex(hex.trim())
            .map_err(|err| anyhow::anyhow!("invalid subject public key: {err}"))?,
        None => Ed25519PublicKey::from_bytes([0u8; 32]),
    };
    let repo_id = RepoId::parse(repo)?;
    let perms: BTreeSet<Permission> = permissions
        .iter()
        .map(|p| parse_permission(p))
        .collect::<Result<_>>()?;
    if perms.is_empty() {
        bail!("at least one permission must be specified via --permissions");
    }
    let path_prefixes: Vec<CanonicalPath> = prefixes
        .iter()
        .filter(|s| !s.trim().is_empty())
        .map(|p| CanonicalPath::parse(p.trim()))
        .collect::<std::result::Result<_, _>>()?;

    let now_ms = current_epoch_ms();
    let ttl_ms = i64::try_from(ttl_secs.saturating_mul(1000)).unwrap_or(i64::MAX);
    let expires_at_ms = now_ms.saturating_add(ttl_ms);

    let token = mint_scoped_token(
        &issuer_kp,
        issuer_id,
        subject_id,
        subject_pk,
        CapabilityScope::new(repo_id, path_prefixes, perms),
        now_ms,
        expires_at_ms,
    )?;
    let bearer = encode_bearer_token(&token)?;

    let out = serde_json::json!({
        "token": token,
        "bearer": bearer,
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

fn run_tls_init(hosts: &[String], cert_out: &Path, key_out: &Path) -> Result<()> {
    let bundle = generate_self_signed_tls(hosts)?;
    fs::write(cert_out, &bundle.cert_pem)
        .with_context(|| format!("failed to write cert `{}`", cert_out.display()))?;
    fs::write(key_out, &bundle.key_pem)
        .with_context(|| format!("failed to write key `{}`", key_out.display()))?;
    let out = serde_json::json!({
        "cert": cert_out,
        "key": key_out,
        "hosts": hosts,
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

async fn run_backup(data_dir: &Path, out: &Path, json_out: bool) -> Result<()> {
    let db_path = data_dir.join("meta.db");
    let report = backup_sqlite_path(&db_path, out)
        .await
        .with_context(|| format!("hot backup failed for `{}`", db_path.display()))?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "backup written to `{}` ({} bytes, schema_version={}, integrity_ok={})",
            report.backup_path.display(),
            report.bytes,
            report.schema_version,
            report.integrity_ok
        );
    }
    Ok(())
}

async fn run_restore(backup: &Path, data_dir: &Path, json_out: bool) -> Result<()> {
    let db_path = data_dir.join("meta.db");
    let report = restore_sqlite_backup(backup, &db_path)
        .await
        .with_context(|| format!("restore failed from `{}`", backup.display()))?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "restored `{}` from `{}` (schema_version={}, integrity_ok={})",
            report.target_path.display(),
            report.backup_path.display(),
            report.schema_version,
            report.integrity_ok
        );
    }
    Ok(())
}

async fn run_gc(
    data_dir: &Path,
    cache_dir: Option<PathBuf>,
    min_age_secs: u64,
    wal_window: u64,
    dry_run: bool,
    raw_repos: &[String],
    json_out: bool,
) -> Result<()> {
    let cas = LocalNvmeCas::new(LocalCasConfig::new(data_dir.join("cas")))?;
    let store = SqliteMetadataStore::open(SqliteStoreConfig::new(data_dir.join("meta.db"))).await?;
    let repos: Vec<RepoId> = raw_repos
        .iter()
        .map(|raw| RepoId::parse(raw))
        .collect::<std::result::Result<_, _>>()?;
    let policy = GcPolicyConfig::new(
        wal_window,
        Duration::from_secs(min_age_secs),
        dry_run,
        cache_dir,
    );

    let report = run_online_gc(&cas, &store, &repos, &policy).await?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "gc complete (dry_run={}, reachable={}, scanned={}, deleted={}, reclaimed_bytes={}, skipped_recent={})",
            report.dry_run,
            report.reachable_objects,
            report.scanned_objects,
            report.deleted_objects,
            report.reclaimed_bytes,
            report.skipped_recent_objects
        );
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    init_tracing();
    let cli = Cli::parse();
    match cli.command {
        None => Ok(()),
        Some(Commands::Serve {
            config,
            listen,
            data_dir,
            tls_cert,
            tls_key,
            insecure_http,
            issuer_keys,
        }) => {
            run_serve(
                config,
                listen,
                data_dir,
                tls_cert,
                tls_key,
                insecure_http,
                issuer_keys,
            )
            .await
        }
        Some(Commands::Keygen { out }) => run_keygen(out),
        Some(Commands::MintToken {
            issuer_secret,
            issuer,
            subject,
            subject_public_key,
            repo,
            permissions,
            prefixes,
            ttl_secs,
        }) => run_mint_token(
            &issuer_secret,
            &issuer,
            &subject,
            subject_public_key.as_deref(),
            &repo,
            &permissions,
            &prefixes,
            ttl_secs,
        ),
        Some(Commands::TlsInit {
            hosts,
            cert_out,
            key_out,
        }) => run_tls_init(&hosts, &cert_out, &key_out),
        Some(Commands::Backup {
            data_dir,
            out,
            json,
        }) => run_backup(&data_dir, &out, json).await,
        Some(Commands::Restore {
            backup,
            data_dir,
            json,
        }) => run_restore(&backup, &data_dir, json).await,
        Some(Commands::Gc {
            data_dir,
            cache_dir,
            min_age_secs,
            wal_window,
            dry_run,
            repos,
            json,
        }) => {
            run_gc(
                &data_dir,
                cache_dir,
                min_age_secs,
                wal_window,
                dry_run,
                &repos,
                json,
            )
            .await
        }
    }
}
