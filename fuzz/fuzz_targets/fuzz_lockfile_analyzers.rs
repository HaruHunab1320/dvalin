#![no_main]

use dvalin_forge::graph::LockfileKind;
use dvalin_forge::lockfile::{LockfileRegistry, YamlDocument};
use libfuzzer_sys::fuzz_target;

const FUZZ_MAX_BYTES: usize = 1024 * 1024;

fuzz_target!(|data: &[u8]| {
    let _ = YamlDocument::parse(data);

    let registry = LockfileRegistry::new();
    for kind in [
        LockfileKind::Pnpm,
        LockfileKind::Cargo,
        LockfileKind::Npm,
        LockfileKind::Uv,
        LockfileKind::Generic,
    ] {
        if let Ok(map) = registry.analyze(kind, data, FUZZ_MAX_BYTES, "fuzz-lockfile") {
            let _ = map.digest_for(kind, ".");
            if let Some(first_importer) = map.importers.keys().next() {
                let first_digest = map.digest_for(kind, first_importer);
                assert!(first_digest.is_ok());
            }
        }
        let _ = registry.analyze(kind, data, 128, "fuzz-lockfile-small-cap");
    }
});
