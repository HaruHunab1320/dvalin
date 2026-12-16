set shell := ["zsh", "-cu"]

default:
    @just --list

fmt:
    cargo fmt --all

fmt-check:
    cargo fmt --all -- --check

clippy:
    cargo clippy --workspace --all-targets --all-features -- -D warnings

deny:
    cargo deny check

test:
    cargo nextest run --workspace

doctest:
    cargo test --workspace --doc

boundary:
    cargo nextest run -p dvalin-sim --test architecture_dag

sim *args:
    cargo run -p dvalin-sim -- {{args}}

check: fmt-check clippy deny test doctest boundary
