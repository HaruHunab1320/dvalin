set shell := ["zsh", "-cu"]

default:
    @just --list

fmt:
    cargo fmt --all

fmt-check:
    cargo fmt --all -- --check

clippy:
    cargo clippy --workspace --all-targets --all-features -- -D warnings

test:
    cargo test --workspace

doctest:
    cargo test --workspace --doc

sim *args:
    cargo run -p dvalin-sim -- {{args}}

check: fmt-check clippy test doctest
