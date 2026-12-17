//! Authoritative daemon entrypoint for Dvalin (`dvalind`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use dvalin_cas::{LocalCasConfig, LocalNvmeCas};
use dvalin_core::{
    ActorId, CanonicalPath, CapabilityScope, MetadataStore, Permission, RefName, RepoId,
};
use dvalin_git_bridge::{
    GitImportConfig, GitImporter, GitMirrorConfig, GitMirrorExporter, SubmodulePolicy,
};
use dvalin_proto::v1::Ed25519PublicKey;
use dvalin_server::{
    AuthVerifier, Ed25519Keypair, GcPolicyConfig, ServerState, checked_epoch_ms,
    encode_bearer_token, generate_keypair, generate_self_signed_tls,
    load_rustls_server_config_with_client_ca, mint_scoped_token, record_audit_event, run_online_gc,
    serve_listener,
};
use dvalin_store::{
    SqliteMetadataStore, SqliteStoreConfig, backup_sqlite_path, restore_sqlite_backup,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

static ATOMIC_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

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

#[derive(Copy, Clone, Debug, Default, ValueEnum)]
enum SubmodulePolicyArg {
    #[default]
    Reject,
    Skip,
    #[value(name = "record-marker")]
    RecordMarker,
}

impl From<SubmodulePolicyArg> for SubmodulePolicy {
    fn from(arg: SubmodulePolicyArg) -> Self {
        match arg {
            SubmodulePolicyArg::Reject => Self::Reject,
            SubmodulePolicyArg::Skip => Self::Skip,
            SubmodulePolicyArg::RecordMarker => Self::RecordMarker,
        }
    }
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
        /// Optional PEM-encoded CA certificate bundle for mTLS client verification.
        #[arg(long)]
        tls_client_ca: Option<PathBuf>,
        /// Disable TLS and listen over plain HTTP/2 + HTTP/1.1 (loopback only).
        #[arg(long)]
        insecure_http: bool,
        /// Require Ed25519 proof-of-possession headers on all authenticated requests.
        #[arg(long)]
        require_pop: bool,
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
        /// Optional state directory containing `meta.db` to record an audit log entry.
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Revoke an existing capability token by `token_id` in `data-dir/meta.db`.
    RevokeToken {
        /// State directory containing `meta.db`.
        #[arg(long, default_value = ".dvalind")]
        data_dir: PathBuf,
        /// Unique capability token identifier (`token_id`) to revoke.
        #[arg(long)]
        token_id: String,
        /// Optional human-readable revocation reason.
        #[arg(long)]
        reason: Option<String>,
        /// Emit machine-readable JSON summary.
        #[arg(long)]
        json: bool,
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
    /// Import commits, trees, blobs, and refs from a Git repository via `git fast-export`.
    ImportGit(ImportGitArgs),
    /// Incrementally export landed Dvalin changesets to a Git repository via `git fast-import`.
    MirrorGit(MirrorGitArgs),
}

#[derive(Debug, Default, Deserialize)]
struct ServeConfigFile {
    listen: Option<SocketAddr>,
    data_dir: Option<PathBuf>,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    tls_client_ca: Option<PathBuf>,
    insecure_http: Option<bool>,
    require_pop: Option<bool>,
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

fn cli_actor() -> Result<ActorId> {
    Ok(ActorId::parse("cli:dvalind")?)
}

fn write_atomic_file(path: &Path, data: &[u8], secret_permissions: bool) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory `{}`", parent.display()))?;
    }

    let seq = ATOMIC_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("dvalind");
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    let write_res = (|| -> Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);

        #[cfg(unix)]
        if secret_permissions {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let mut file = opts
            .open(&tmp_path)
            .with_context(|| format!("failed to stage temp file `{}`", tmp_path.display()))?;
        file.write_all(data)
            .with_context(|| format!("failed to write temp file `{}`", tmp_path.display()))?;
        file.sync_all()
            .with_context(|| format!("failed to sync temp file `{}`", tmp_path.display()))?;

        #[cfg(unix)]
        if secret_permissions {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))
                .with_context(|| format!("failed to chmod 0600 `{}`", tmp_path.display()))?;
        }

        #[cfg(not(unix))]
        let _ = secret_permissions;

        fs::rename(&tmp_path, path)
            .with_context(|| format!("failed to persist file `{}`", path.display()))?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

struct ServeArgs {
    config: Option<PathBuf>,
    listen: Option<SocketAddr>,
    data_dir: Option<PathBuf>,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    tls_client_ca: Option<PathBuf>,
    insecure_http: bool,
    require_pop: bool,
    issuer_keys: Vec<String>,
}

async fn run_serve(args: ServeArgs) -> Result<()> {
    let file_cfg = match args.config {
        Some(path) => {
            let text = fs::read_to_string(&path)
                .with_context(|| format!("failed to read config `{}`", path.display()))?;
            toml::from_str::<ServeConfigFile>(&text)
                .with_context(|| format!("invalid TOML config `{}`", path.display()))?
        }
        None => ServeConfigFile::default(),
    };

    let listen_addr = args
        .listen
        .or(file_cfg.listen)
        .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 8443)));
    let data_root = args
        .data_dir
        .or(file_cfg.data_dir)
        .unwrap_or_else(|| PathBuf::from(".dvalind"));
    let plain_http = args.insecure_http || file_cfg.insecure_http.unwrap_or(false);
    let require_pop = args.require_pop || file_cfg.require_pop.unwrap_or(false);
    let cert_path = args.tls_cert.or(file_cfg.tls_cert);
    let key_path = args.tls_key.or(file_cfg.tls_key);
    let client_ca_path = args.tls_client_ca.or(file_cfg.tls_client_ca);

    if cert_path.is_some() ^ key_path.is_some() {
        bail!("--tls-cert and --tls-key must either both be provided or both omitted");
    }
    if plain_http && !listen_addr.ip().is_loopback() {
        bail!(
            "refusing --insecure-http on non-loopback address `{listen_addr}`; bind loopback or enable TLS"
        );
    }
    if plain_http && (cert_path.is_some() || key_path.is_some() || client_ca_path.is_some()) {
        bail!(
            "TLS flags (--tls-cert, --tls-key, --tls-client-ca) cannot be combined with --insecure-http"
        );
    }

    let cas = Arc::new(LocalNvmeCas::new(LocalCasConfig::new(
        data_root.join("cas"),
    ))?);
    let store = Arc::new(
        SqliteMetadataStore::open(SqliteStoreConfig::new(data_root.join("meta.db"))).await?,
    );

    let mut auth = AuthVerifier::new().with_require_pop(require_pop);
    let all_issuer_specs = file_cfg
        .issuer_keys
        .unwrap_or_default()
        .into_iter()
        .chain(args.issuer_keys);
    for spec in all_issuer_specs {
        let key = parse_public_key_spec(&spec)?;
        auth.add_issuer(key);
    }

    let tls_cfg = if plain_http {
        None
    } else {
        let client_ca_pem =
            match client_ca_path {
                Some(ref path) => Some(fs::read(path).with_context(|| {
                    format!("failed to read TLS client CA `{}`", path.display())
                })?),
                None => None,
            };
        if let (Some(cert), Some(key)) = (cert_path, key_path) {
            let cert_pem = fs::read(&cert)
                .with_context(|| format!("failed to read TLS cert `{}`", cert.display()))?;
            let key_pem = fs::read(&key)
                .with_context(|| format!("failed to read TLS key `{}`", key.display()))?;
            Some(load_rustls_server_config_with_client_ca(
                &cert_pem,
                &key_pem,
                client_ca_pem.as_deref(),
            )?)
        } else {
            let bundle =
                generate_self_signed_tls(&["localhost".to_owned(), "127.0.0.1".to_owned()])?;
            Some(load_rustls_server_config_with_client_ca(
                bundle.cert_pem.as_bytes(),
                bundle.key_pem.as_bytes(),
                client_ca_pem.as_deref(),
            )?)
        }
    };

    let listener = TcpListener::bind(listen_addr).await?;
    let bound = listener.local_addr()?;
    tracing::info!(%bound, tls = tls_cfg.is_some(), require_pop, "dvalind listening");

    let state = ServerState::new(cas, Arc::clone(&store) as _, Arc::new(auth))
        .with_sqlite_forge_queue(store);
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
        write_atomic_file(&path, format!("{json}\n").as_bytes(), true)?;
    }
    println!("{json}");
    Ok(())
}

struct MintTokenArgs<'a> {
    issuer_secret: &'a str,
    issuer: &'a str,
    subject: &'a str,
    subject_public_key: Option<&'a str>,
    repo: &'a str,
    permissions: &'a [String],
    prefixes: &'a [String],
    ttl_secs: u64,
    data_dir: Option<&'a Path>,
}

async fn run_mint_token(args: MintTokenArgs<'_>) -> Result<()> {
    let issuer_kp = parse_secret_key_spec(args.issuer_secret)?;
    let issuer_id = ActorId::parse(args.issuer)?;
    let subject_id = ActorId::parse(args.subject)?;
    let subject_pk = match args.subject_public_key {
        Some(hex) => Ed25519PublicKey::from_hex(hex.trim())
            .map_err(|err| anyhow::anyhow!("invalid subject public key: {err}"))?,
        None => Ed25519PublicKey::from_bytes([0u8; 32]),
    };
    let repo_id = RepoId::parse(args.repo)?;
    let perms: BTreeSet<Permission> = args
        .permissions
        .iter()
        .map(|p| parse_permission(p))
        .collect::<Result<_>>()?;
    if perms.is_empty() {
        bail!("at least one permission must be specified via --permissions");
    }
    let path_prefixes: Vec<CanonicalPath> = args
        .prefixes
        .iter()
        .filter(|s| !s.trim().is_empty())
        .map(|p| CanonicalPath::parse(p.trim()))
        .collect::<std::result::Result<_, _>>()?;

    let now_ms = checked_epoch_ms()?;
    let ttl_ms = i64::try_from(args.ttl_secs.saturating_mul(1000)).unwrap_or(i64::MAX);
    let expires_at_ms = now_ms.saturating_add(ttl_ms);

    let token = mint_scoped_token(
        &issuer_kp,
        issuer_id,
        subject_id.clone(),
        subject_pk,
        CapabilityScope::new(repo_id.clone(), path_prefixes, perms.clone()),
        now_ms,
        expires_at_ms,
    )?;
    let bearer = encode_bearer_token(&token)?;

    let target_db = if let Some(dir) = args.data_dir {
        Some(dir.join("meta.db"))
    } else {
        let default_db = Path::new(".dvalind").join("meta.db");
        default_db.is_file().then_some(default_db)
    };
    if let Some(db_path) = target_db {
        let store = SqliteMetadataStore::open(SqliteStoreConfig::new(&db_path)).await?;
        let actor = cli_actor()?;
        record_audit_event(
            &store,
            Some(&repo_id),
            &actor,
            "cli.mint_token",
            json!({
                "token_id": token.payload.token_id,
                "subject": subject_id,
                "permissions": perms,
                "expires_at_ms": expires_at_ms,
            }),
        )
        .await?;
    }

    let out = serde_json::json!({
        "token": token,
        "bearer": bearer,
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

async fn run_revoke_token(
    data_dir: &Path,
    token_id: &str,
    reason: Option<&str>,
    json_out: bool,
) -> Result<()> {
    let trimmed = token_id.trim();
    if trimmed.is_empty() {
        bail!("--token-id must not be empty");
    }
    let db_path = data_dir.join("meta.db");
    let store = SqliteMetadataStore::open(SqliteStoreConfig::new(&db_path)).await?;
    let revoked_at_ms = checked_epoch_ms()?;
    store.revoke_token(trimmed, revoked_at_ms, reason).await?;
    let actor = cli_actor()?;
    record_audit_event(
        &store,
        None,
        &actor,
        "cli.revoke_token",
        json!({
            "token_id": trimmed,
            "reason": reason,
        }),
    )
    .await?;

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "token_id": trimmed,
                "revoked_at_ms": revoked_at_ms,
                "reason": reason,
            }))?
        );
    } else {
        println!("revoked token `{trimmed}` at {revoked_at_ms}");
    }
    Ok(())
}

fn run_tls_init(hosts: &[String], cert_out: &Path, key_out: &Path) -> Result<()> {
    let bundle = generate_self_signed_tls(hosts)?;
    write_atomic_file(cert_out, bundle.cert_pem.as_bytes(), false)?;
    write_atomic_file(key_out, bundle.key_pem.as_bytes(), true)?;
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
    let store = SqliteMetadataStore::open(SqliteStoreConfig::new(&db_path)).await?;
    let actor = cli_actor()?;
    record_audit_event(
        &store,
        None,
        &actor,
        "cli.backup",
        json!({
            "backup_path": report.backup_path,
            "bytes": report.bytes,
            "schema_version": report.schema_version,
        }),
    )
    .await?;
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
    let store = SqliteMetadataStore::open(SqliteStoreConfig::new(&db_path)).await?;
    let actor = cli_actor()?;
    record_audit_event(
        &store,
        None,
        &actor,
        "cli.restore",
        json!({
            "backup_path": report.backup_path,
            "target_path": report.target_path,
            "schema_version": report.schema_version,
        }),
    )
    .await?;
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
    let actor = cli_actor()?;
    record_audit_event(
        &store,
        None,
        &actor,
        "cli.gc",
        json!({
            "dry_run": report.dry_run,
            "repos": raw_repos,
            "reachable_objects": report.reachable_objects,
            "scanned_objects": report.scanned_objects,
            "deleted_objects": report.deleted_objects,
            "reclaimed_bytes": report.reclaimed_bytes,
            "skipped_recent_objects": report.skipped_recent_objects,
        }),
    )
    .await?;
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

#[derive(Debug, Args)]
struct ImportGitArgs {
    /// Target Dvalin repository ID.
    #[arg(long)]
    repo: String,
    /// Source Git repository directory (working tree or bare repository).
    #[arg(long)]
    source: PathBuf,
    /// Optional Git refs or revision ranges to import (repeatable or comma-delimited).
    #[arg(long = "refs", value_delimiter = ',')]
    refs: Vec<String>,
    /// Optional maximum commit count per selected ref (`-n <N>`).
    #[arg(long)]
    max_commits: Option<usize>,
    /// Stream incremental Git deltas without `--full-tree` re-emission (default).
    #[arg(long, conflicts_with = "full_tree")]
    delta: bool,
    /// Pass `--full-tree` to `git fast-export` instead of incremental delta mode.
    #[arg(long, conflicts_with = "delta")]
    full_tree: bool,
    /// Policy for Git `160000` gitlink (submodule) entries.
    #[arg(long, value_enum, default_value_t = SubmodulePolicyArg::Reject)]
    submodules: SubmodulePolicyArg,
    /// State directory containing `cas/` and `meta.db`.
    #[arg(long, default_value = ".dvalind")]
    data_dir: PathBuf,
    /// Emit machine-readable JSON summary.
    #[arg(long)]
    json: bool,
}

async fn run_import_git(args: ImportGitArgs) -> Result<()> {
    let _ = args.delta;
    let repo_id = RepoId::parse(&args.repo)?;
    if !args.source.exists() {
        bail!(
            "source Git repository `{}` does not exist",
            args.source.display()
        );
    }

    let cas = Arc::new(LocalNvmeCas::new(LocalCasConfig::new(
        args.data_dir.join("cas"),
    ))?);
    let store = Arc::new(
        SqliteMetadataStore::open(SqliteStoreConfig::new(args.data_dir.join("meta.db"))).await?,
    );

    let mut config = GitImportConfig::new(repo_id.clone(), &args.source)
        .with_full_tree(args.full_tree)
        .with_max_commits(args.max_commits)
        .with_submodule_policy(args.submodules.into());
    if !args.refs.is_empty() {
        config = config.with_refs(args.refs);
    }

    let importer = GitImporter::new(cas, Arc::clone(&store) as _);
    let report = importer.import(&config).await?;

    let actor = cli_actor()?;
    record_audit_event(
        store.as_ref(),
        Some(&repo_id),
        &actor,
        "admin.git_import",
        json!({
            "repo": repo_id,
            "source": args.source,
            "commits_imported": report.commits_imported,
            "blobs_stored": report.blobs_stored,
            "trees_stored": report.trees_stored,
            "full_tree": args.full_tree,
            "head_changeset": report.head_changeset,
            "imported_refs": report.imported_refs,
        }),
    )
    .await?;

    if args.json {
        let payload = json!({
            "repo": repo_id,
            "full_tree": args.full_tree,
            "commits_imported": report.commits_imported,
            "blobs_stored": report.blobs_stored,
            "trees_stored": report.trees_stored,
            "imported_refs": report.imported_refs,
            "head_changeset": report.head_changeset,
            "git_commit_map": report.git_commit_map,
            "dvalin_commit_map": report.dvalin_commit_map,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        let head_str = report
            .head_changeset
            .map_or_else(|| "none".to_owned(), |id| id.to_hex());
        println!(
            "imported repo `{repo_id}` from `{}` (commits={}, blobs={}, trees={}, refs={}, full_tree={}, head={head_str})",
            args.source.display(),
            report.commits_imported,
            report.blobs_stored,
            report.trees_stored,
            report.imported_refs.len(),
            args.full_tree,
        );
    }
    Ok(())
}

#[derive(Debug, Args)]
struct MirrorGitArgs {
    /// Source Dvalin repository ID.
    #[arg(long)]
    repo: String,
    /// Target local Git repository path (initialized bare if missing).
    #[arg(long)]
    target: PathBuf,
    /// Persistent mirror watermark JSON path (defaults to `<data-dir>/mirrors/<repo>.watermark.json`).
    #[arg(long)]
    watermark: Option<PathBuf>,
    /// Optional Dvalin refs to mirror (repeatable or comma-delimited).
    #[arg(long = "refs", value_delimiter = ',')]
    refs: Vec<String>,
    /// Optional Git remote name, URL, or bare path to `git push` after export.
    #[arg(long)]
    remote: Option<String>,
    /// State directory containing `cas/` and `meta.db`.
    #[arg(long, default_value = ".dvalind")]
    data_dir: PathBuf,
    /// Emit machine-readable JSON summary.
    #[arg(long)]
    json: bool,
}

async fn run_mirror_git(args: MirrorGitArgs) -> Result<()> {
    let repo_id = RepoId::parse(&args.repo)?;
    let watermark_path = args.watermark.unwrap_or_else(|| {
        args.data_dir
            .join("mirrors")
            .join(format!("{repo_id}.watermark.json"))
    });
    let parsed_refs: Vec<RefName> = args
        .refs
        .iter()
        .map(|raw| RefName::parse(raw.trim()))
        .collect::<std::result::Result<_, _>>()?;

    let cas = Arc::new(LocalNvmeCas::new(LocalCasConfig::new(
        args.data_dir.join("cas"),
    ))?);
    let store = Arc::new(
        SqliteMetadataStore::open(SqliteStoreConfig::new(args.data_dir.join("meta.db"))).await?,
    );

    let mut config = GitMirrorConfig::new(repo_id.clone(), &args.target, &watermark_path);
    if !parsed_refs.is_empty() {
        config = config.with_refs(parsed_refs);
    }
    if let Some(remote) = args.remote {
        config = config.with_remote(Some(remote));
    }

    let exporter = GitMirrorExporter::new(cas, Arc::clone(&store) as _);
    let report = exporter.export(&config).await?;

    let actor = cli_actor()?;
    record_audit_event(
        store.as_ref(),
        Some(&repo_id),
        &actor,
        "admin.git_mirror",
        json!({
            "repo": repo_id,
            "target": args.target,
            "watermark_path": watermark_path,
            "commits_exported": report.commits_exported,
            "blobs_exported": report.blobs_exported,
            "updated_refs": report.updated_refs,
            "pushed": report.pushed,
            "last_mirrored_changeset": report.watermark.last_mirrored_changeset,
        }),
    )
    .await?;

    if args.json {
        let ref_map_json: BTreeMap<&str, serde_json::Value> = report
            .watermark
            .ref_map
            .iter()
            .map(|(name, entry)| {
                (
                    name.as_str(),
                    json!({
                        "changeset_id": entry.changeset_id,
                        "git_commit": entry.git_commit,
                    }),
                )
            })
            .collect();
        let payload = json!({
            "repo": repo_id,
            "target": args.target,
            "watermark_path": watermark_path,
            "commits_exported": report.commits_exported,
            "blobs_exported": report.blobs_exported,
            "updated_refs": report.updated_refs,
            "pushed": report.pushed,
            "watermark": {
                "last_mirrored_changeset": report.watermark.last_mirrored_changeset,
                "ref_map": ref_map_json,
                "exported_commits": report.watermark.exported_commits,
                "updated_at_ms": report.watermark.updated_at_ms,
            },
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!(
            "mirrored repo `{repo_id}` to `{}` (commits={}, blobs={}, refs={}, pushed={}, watermark={})",
            args.target.display(),
            report.commits_exported,
            report.blobs_exported,
            report.updated_refs.len(),
            report.pushed,
            watermark_path.display(),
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
        Some(command) => dispatch_command(command).await,
    }
}

async fn dispatch_command(command: Commands) -> Result<()> {
    match command {
        Commands::Serve {
            config,
            listen,
            data_dir,
            tls_cert,
            tls_key,
            tls_client_ca,
            insecure_http,
            require_pop,
            issuer_keys,
        } => {
            run_serve(ServeArgs {
                config,
                listen,
                data_dir,
                tls_cert,
                tls_key,
                tls_client_ca,
                insecure_http,
                require_pop,
                issuer_keys,
            })
            .await
        }
        Commands::Keygen { out } => run_keygen(out),
        Commands::MintToken {
            issuer_secret,
            issuer,
            subject,
            subject_public_key,
            repo,
            permissions,
            prefixes,
            ttl_secs,
            data_dir,
        } => {
            run_mint_token(MintTokenArgs {
                issuer_secret: &issuer_secret,
                issuer: &issuer,
                subject: &subject,
                subject_public_key: subject_public_key.as_deref(),
                repo: &repo,
                permissions: &permissions,
                prefixes: &prefixes,
                ttl_secs,
                data_dir: data_dir.as_deref(),
            })
            .await
        }
        Commands::RevokeToken {
            data_dir,
            token_id,
            reason,
            json,
        } => run_revoke_token(&data_dir, &token_id, reason.as_deref(), json).await,
        Commands::TlsInit {
            hosts,
            cert_out,
            key_out,
        } => run_tls_init(&hosts, &cert_out, &key_out),
        Commands::Backup {
            data_dir,
            out,
            json,
        } => run_backup(&data_dir, &out, json).await,
        Commands::Restore {
            backup,
            data_dir,
            json,
        } => run_restore(&backup, &data_dir, json).await,
        Commands::Gc {
            data_dir,
            cache_dir,
            min_age_secs,
            wal_window,
            dry_run,
            repos,
            json,
        } => {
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
        Commands::ImportGit(args) => run_import_git(args).await,
        Commands::MirrorGit(args) => run_mirror_git(args).await,
    }
}
