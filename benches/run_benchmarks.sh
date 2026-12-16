#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROFILE="release"
OUT_DIR="$ROOT_DIR/target/bench-results"

usage() {
  cat <<'EOF'
Usage: benches/run_benchmarks.sh [--profile release|debug] [--out-dir PATH]

Runs Dvalin's reproducible local benchmark suite:
  1. dvalin-workspace 10,000-file CoW materialize() and O(edited) status() benchmark
  2. dvalin-forge 100-target / 10,200-file Merkle AffectedPruner scale benchmark
  3. dvalin-forge end-to-end CoW Action Cache hit and artifact hydration test
  4. dvalin-sim 50-agent chaos & throughput benchmark (JSON output)
  5. dvalin-sim 100-agent chaos & throughput benchmark (JSON output)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile)
      if [[ $# -lt 2 ]]; then
        echo "error: --profile requires an argument (release or debug)" >&2
        exit 2
      fi
      PROFILE="$2"
      shift 2
      ;;
    --out-dir)
      if [[ $# -lt 2 ]]; then
        echo "error: --out-dir requires an argument" >&2
        exit 2
      fi
      OUT_DIR="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

CARGO_PROFILE_ARGS=()
if [[ "$PROFILE" == "release" ]]; then
  CARGO_PROFILE_ARGS=(--release)
elif [[ "$PROFILE" == "debug" ]]; then
  CARGO_PROFILE_ARGS=()
else
  echo "error: unsupported --profile '$PROFILE' (expected 'release' or 'debug')" >&2
  exit 2
fi

mkdir -p "$OUT_DIR"

detect_cpu() {
  if command -v sysctl >/dev/null 2>&1 && sysctl -n machdep.cpu.brand_string >/dev/null 2>&1; then
    sysctl -n machdep.cpu.brand_string
  elif [[ -r /proc/cpuinfo ]]; then
    awk -F: '/model name/{gsub(/^[ \t]+/, "", $2); print $2; exit}' /proc/cpuinfo
  else
    uname -m
  fi
}

detect_cores() {
  if command -v sysctl >/dev/null 2>&1 && sysctl -n hw.ncpu >/dev/null 2>&1; then
    sysctl -n hw.ncpu
  elif command -v nproc >/dev/null 2>&1; then
    nproc
  else
    echo "unknown"
  fi
}

detect_fs() {
  if command -v df >/dev/null 2>&1; then
    df -T "$ROOT_DIR" 2>/dev/null | awk 'NR==2{print $2}' || df -P "$ROOT_DIR" | awk 'NR==2{print $1}'
  else
    echo "unknown"
  fi
}

cd "$ROOT_DIR"

echo "=== Dvalin Benchmark Environment ==="
echo "timestamp_utc : $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "git_head      : $(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
echo "os_kernel     : $(uname -srm)"
echo "cpu           : $(detect_cpu) ($(detect_cores) logical cores)"
echo "workspace_fs  : $(detect_fs)"
echo "rustc         : $(rustc --version)"
echo "cargo_profile : $PROFILE"
echo "output_dir    : $OUT_DIR"
echo

echo "[0/5] Pre-building dvalin-sim and benchmark test binaries ($PROFILE)..."
cargo build "${CARGO_PROFILE_ARGS[@]}" -p dvalin-sim --bin dvalin-sim
cargo test "${CARGO_PROFILE_ARGS[@]}" --no-run -p dvalin-workspace --test cow_workspace
cargo test "${CARGO_PROFILE_ARGS[@]}" --no-run -p dvalin-forge --test graph_prune --test action_cache
echo

echo "[1/5] Running 10,000-file CoW materialize() + O(edited) status() benchmark..."
cargo test "${CARGO_PROFILE_ARGS[@]}" \
  -p dvalin-workspace --test cow_workspace \
  benchmark_10000_files_materialize_and_status -- --nocapture \
  | tee "$OUT_DIR/cow-10k.log"
echo

echo "[2/5] Running 100-target / 10,200-file Forge Merkle prune benchmark..."
cargo test "${CARGO_PROFILE_ARGS[@]}" \
  -p dvalin-forge --test graph_prune \
  scale_benchmark_100_targets_10000_files_prunes_under_10ms -- --nocapture \
  | tee "$OUT_DIR/forge-prune-100x102.log"
echo

echo "[3/5] Running Forge Action Cache hit & artifact hydration benchmark..."
cargo test "${CARGO_PROFILE_ARGS[@]}" \
  -p dvalin-forge --test action_cache \
  end_to_end_cow_workspace_cache_hit_and_artifact_hydration -- --nocapture \
  | tee "$OUT_DIR/forge-action-cache.log"
echo

echo "[4/5] Running dvalin-sim (50 agents, 3 rounds, seed=42, conflict-rate=0.15, files=200)..."
cargo run "${CARGO_PROFILE_ARGS[@]}" -p dvalin-sim --bin dvalin-sim -- \
  --agents 50 \
  --rounds 3 \
  --seed 42 \
  --conflict-rate 0.15 \
  --files 200 \
  --json \
  | tee "$OUT_DIR/sim-50.json"
echo

echo "[5/5] Running dvalin-sim (100 agents, 3 rounds, seed=42, conflict-rate=0.15, files=200)..."
cargo run "${CARGO_PROFILE_ARGS[@]}" -p dvalin-sim --bin dvalin-sim -- \
  --agents 100 \
  --rounds 3 \
  --seed 42 \
  --conflict-rate 0.15 \
  --files 200 \
  --json \
  | tee "$OUT_DIR/sim-100.json"
echo

echo "=== Benchmark suite complete ==="
echo "Artifacts saved in: $OUT_DIR"
ls -1 "$OUT_DIR"
