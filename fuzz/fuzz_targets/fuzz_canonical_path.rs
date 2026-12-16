#![no_main]

use dvalin_core::{CanonicalPath, validate_segment, validate_symlink_target};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(raw) = core::str::from_utf8(data) {
        let _ = validate_segment(raw);
        if let Ok(path) = CanonicalPath::parse(raw) {
            assert_eq!(CanonicalPath::parse(path.as_str()), Ok(path.clone()));
            let _ = validate_symlink_target(&path, raw);
        }
    }
});
