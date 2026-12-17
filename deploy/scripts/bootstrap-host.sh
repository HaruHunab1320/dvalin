#!/usr/bin/env bash
set -euo pipefail

# Bootstrap a single-box Linux host for Dvalin (`dvalind` + `dvalin-worker`).
# Separates `dvalind` (user `dvalin`, /var/lib/dvalin) from `dvalin-worker`
# (user `dvalin-worker`, /var/lib/dvalin-worker), generates an Ed25519 issuer
# keypair, self-signed TLS cert/key, bootstrap admin token, least-privilege
# worker capability token (`/etc/dvalin-worker/worker.token`), public CA cert
# (`/etc/dvalin/dvalind.crt.pem`), and `/etc/dvalin/dvalind.toml`.

DVALIND_BIN="${DVALIND_BIN:-dvalind}"
DATA_DIR="${DATA_DIR:-/var/lib/dvalin}"
ETC_DIR="${ETC_DIR:-/etc/dvalin}"
WORKER_DATA_DIR="${WORKER_DATA_DIR:-/var/lib/dvalin-worker}"
WORKER_ETC_DIR="${WORKER_ETC_DIR:-/etc/dvalin-worker}"
SERVICE_USER="${SERVICE_USER:-dvalin}"
SERVICE_GROUP="${SERVICE_GROUP:-dvalin}"
WORKER_USER="${WORKER_USER:-dvalin-worker}"
WORKER_GROUP="${WORKER_GROUP:-dvalin-worker}"
TLS_HOSTS="${TLS_HOSTS:-localhost,127.0.0.1}"
BOOTSTRAP_REPO="${BOOTSTRAP_REPO:-dvalin}"
BOOTSTRAP_SUBJECT="${BOOTSTRAP_SUBJECT:-agent:bootstrap-admin}"
WORKER_SUBJECT="${WORKER_SUBJECT:-agent:dvalin-worker}"
TOKEN_TTL_SECS="${TOKEN_TTL_SECS:-86400}"
WORKER_TOKEN_TTL_SECS="${WORKER_TOKEN_TTL_SECS:-2592000}"
LISTEN_ADDR="${LISTEN_ADDR:-0.0.0.0:8443}"
SKIP_USER_CREATE="${SKIP_USER_CREATE:-0}"
FORCE="${FORCE:-0}"

usage() {
    cat <<'EOF'
Usage: bootstrap-host.sh [options]

Options:
  --dvalind-bin <path>     Path to dvalind binary (default: dvalind)
  --data-dir <path>        Server state directory (default: /var/lib/dvalin)
  --etc-dir <path>         Server config directory (default: /etc/dvalin)
  --worker-data-dir <path> Worker state directory (default: /var/lib/dvalin-worker)
  --worker-etc-dir <path>  Worker config directory (default: /etc/dvalin-worker)
  --hosts <csv>            SAN hostnames/IPs for TLS init (default: localhost,127.0.0.1)
  --repo <id>              Repository ID for bootstrap & worker tokens (default: dvalin)
  --subject <actor>        Actor ID for bootstrap token (default: agent:bootstrap-admin)
  --worker-subject <actor> Actor ID for worker token (default: agent:dvalin-worker)
  --ttl-secs <seconds>     Bootstrap token TTL in seconds (default: 86400)
  --worker-ttl-secs <secs> Worker token TTL in seconds (default: 2592000)
  --listen <host:port>     Daemon listen address in dvalind.toml (default: 0.0.0.0:8443)
  --skip-user-create       Do not attempt useradd/chown (useful for non-root staging)
  --force                  Overwrite existing keys, TLS bundle, tokens, and config
  -h, --help               Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dvalind-bin)
            DVALIND_BIN="$2"
            shift 2
            ;;
        --data-dir)
            DATA_DIR="$2"
            shift 2
            ;;
        --etc-dir)
            ETC_DIR="$2"
            shift 2
            ;;
        --worker-data-dir)
            WORKER_DATA_DIR="$2"
            shift 2
            ;;
        --worker-etc-dir)
            WORKER_ETC_DIR="$2"
            shift 2
            ;;
        --hosts)
            TLS_HOSTS="$2"
            shift 2
            ;;
        --repo)
            BOOTSTRAP_REPO="$2"
            shift 2
            ;;
        --subject)
            BOOTSTRAP_SUBJECT="$2"
            shift 2
            ;;
        --worker-subject)
            WORKER_SUBJECT="$2"
            shift 2
            ;;
        --ttl-secs)
            TOKEN_TTL_SECS="$2"
            shift 2
            ;;
        --worker-ttl-secs)
            WORKER_TOKEN_TTL_SECS="$2"
            shift 2
            ;;
        --listen)
            LISTEN_ADDR="$2"
            shift 2
            ;;
        --skip-user-create)
            SKIP_USER_CREATE=1
            shift
            ;;
        --force)
            FORCE=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if ! command -v "${DVALIND_BIN}" >/dev/null 2>&1; then
    echo "error: dvalind binary '${DVALIND_BIN}' not found in PATH" >&2
    exit 1
fi

umask 077

if [[ "${SKIP_USER_CREATE}" -eq 0 && "$(uname -s)" == "Linux" && "$(id -u)" -eq 0 ]]; then
    if ! getent group "${SERVICE_GROUP}" >/dev/null 2>&1; then
        groupadd --system "${SERVICE_GROUP}"
    fi
    if ! id -u "${SERVICE_USER}" >/dev/null 2>&1; then
        useradd \
            --system \
            --gid "${SERVICE_GROUP}" \
            --home-dir "${DATA_DIR}" \
            --no-create-home \
            --shell /usr/sbin/nologin \
            "${SERVICE_USER}"
    fi
    if ! getent group "${WORKER_GROUP}" >/dev/null 2>&1; then
        groupadd --system "${WORKER_GROUP}"
    fi
    if ! id -u "${WORKER_USER}" >/dev/null 2>&1; then
        useradd \
            --system \
            --gid "${WORKER_GROUP}" \
            --home-dir "${WORKER_DATA_DIR}" \
            --no-create-home \
            --shell /usr/sbin/nologin \
            "${WORKER_USER}"
    fi
fi

KEYS_DIR="${ETC_DIR}/keys"
TLS_DIR="${ETC_DIR}/tls"

mkdir -p \
    "${DATA_DIR}" \
    "${DATA_DIR}/cas" \
    "${DATA_DIR}/cache" \
    "${DATA_DIR}/workspaces" \
    "${DATA_DIR}/backups" \
    "${ETC_DIR}" \
    "${KEYS_DIR}" \
    "${TLS_DIR}" \
    "${WORKER_DATA_DIR}" \
    "${WORKER_DATA_DIR}/cas" \
    "${WORKER_DATA_DIR}/cache" \
    "${WORKER_DATA_DIR}/workspaces" \
    "${WORKER_ETC_DIR}"

chmod 0700 \
    "${DATA_DIR}" "${DATA_DIR}/cas" "${DATA_DIR}/cache" "${DATA_DIR}/workspaces" "${DATA_DIR}/backups"
chmod 0755 "${ETC_DIR}"
chmod 0700 "${KEYS_DIR}" "${TLS_DIR}"
chmod 0700 \
    "${WORKER_DATA_DIR}" "${WORKER_DATA_DIR}/cas" "${WORKER_DATA_DIR}/cache" "${WORKER_DATA_DIR}/workspaces"
chmod 0700 "${WORKER_ETC_DIR}"

ISSUER_KEYPAIR="${KEYS_DIR}/issuer.keypair.json"
ISSUER_PUB_HEX="${KEYS_DIR}/issuer.pub.hex"
TLS_CERT="${TLS_DIR}/dvalind.crt.pem"
TLS_KEY="${TLS_DIR}/dvalind.key.pem"
PUBLIC_CA_CERT="${ETC_DIR}/dvalind.crt.pem"
BOOTSTRAP_TOKEN="${KEYS_DIR}/bootstrap-token.json"
WORKER_TOKEN="${WORKER_ETC_DIR}/worker.token"
CONFIG_FILE="${ETC_DIR}/dvalind.toml"

if [[ ! -f "${ISSUER_KEYPAIR}" || "${FORCE}" -eq 1 ]]; then
    "${DVALIND_BIN}" keygen --out "${ISSUER_KEYPAIR}" >/dev/null
    chmod 0600 "${ISSUER_KEYPAIR}"
fi

if [[ ! -f "${ISSUER_PUB_HEX}" || "${FORCE}" -eq 1 ]]; then
    pub_hex="$(sed -n 's/.*"public_key"[[:space:]]*:[[:space:]]*"\([0-9a-fA-F]\{64\}\)".*/\1/p' "${ISSUER_KEYPAIR}" | head -n 1)"
    if [[ -z "${pub_hex}" ]]; then
        echo "error: failed to parse public_key from ${ISSUER_KEYPAIR}" >&2
        exit 1
    fi
    printf '%s\n' "${pub_hex}" > "${ISSUER_PUB_HEX}"
    chmod 0600 "${ISSUER_PUB_HEX}"
fi

if [[ ! -f "${TLS_CERT}" || ! -f "${TLS_KEY}" || "${FORCE}" -eq 1 ]]; then
    "${DVALIND_BIN}" tls-init \
        --hosts "${TLS_HOSTS}" \
        --cert-out "${TLS_CERT}" \
        --key-out "${TLS_KEY}" >/dev/null
    chmod 0644 "${TLS_CERT}"
    chmod 0600 "${TLS_KEY}"
fi

cp -f "${TLS_CERT}" "${PUBLIC_CA_CERT}"
chmod 0644 "${PUBLIC_CA_CERT}"

if [[ ! -f "${BOOTSTRAP_TOKEN}" || "${FORCE}" -eq 1 ]]; then
    "${DVALIND_BIN}" mint-token \
        --issuer-secret "${ISSUER_KEYPAIR}" \
        --subject "${BOOTSTRAP_SUBJECT}" \
        --repo "${BOOTSTRAP_REPO}" \
        --permissions "read,write,land,worker,admin" \
        --ttl-secs "${TOKEN_TTL_SECS}" > "${BOOTSTRAP_TOKEN}"
    chmod 0600 "${BOOTSTRAP_TOKEN}"
fi

if [[ ! -f "${WORKER_TOKEN}" || "${FORCE}" -eq 1 ]]; then
    "${DVALIND_BIN}" mint-token \
        --issuer-secret "${ISSUER_KEYPAIR}" \
        --subject "${WORKER_SUBJECT}" \
        --repo "${BOOTSTRAP_REPO}" \
        --permissions "read,write,worker" \
        --ttl-secs "${WORKER_TOKEN_TTL_SECS}" > "${WORKER_TOKEN}"
    chmod 0600 "${WORKER_TOKEN}"
fi

if [[ ! -f "${CONFIG_FILE}" || "${FORCE}" -eq 1 ]]; then
    cat > "${CONFIG_FILE}" <<EOF
listen = "${LISTEN_ADDR}"
data_dir = "${DATA_DIR}"
tls_cert = "${TLS_CERT}"
tls_key = "${TLS_KEY}"
insecure_http = false
issuer_keys = [
  "${ISSUER_PUB_HEX}",
]
EOF
    chmod 0600 "${CONFIG_FILE}"
fi

if [[ "${SKIP_USER_CREATE}" -eq 0 && "$(uname -s)" == "Linux" && "$(id -u)" -eq 0 ]]; then
    chown -R "${SERVICE_USER}:${SERVICE_GROUP}" "${DATA_DIR}" "${ETC_DIR}"
    chown -R "${WORKER_USER}:${WORKER_GROUP}" "${WORKER_DATA_DIR}" "${WORKER_ETC_DIR}"
fi

echo "Dvalin host bootstrap complete:"
echo "  Server data dir: ${DATA_DIR} (${SERVICE_USER}:${SERVICE_GROUP})"
echo "  Worker data dir: ${WORKER_DATA_DIR} (${WORKER_USER}:${WORKER_GROUP})"
echo "  Config file:     ${CONFIG_FILE}"
echo "  Public CA cert:  ${PUBLIC_CA_CERT} (mode 0644)"
echo "  Issuer pubkey:   ${ISSUER_PUB_HEX}"
echo "  Bootstrap token: ${BOOTSTRAP_TOKEN} (mode 0600)"
echo "  Worker token:    ${WORKER_TOKEN} (mode 0600, scope read,write,worker)"
