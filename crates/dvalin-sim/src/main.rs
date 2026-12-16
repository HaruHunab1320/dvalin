//! Local chaos simulator entrypoint (`dvalin-sim`).

use anyhow::{Result, bail};

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        None => Ok(()),
        Some("--version") => {
            println!("{} {}", dvalin_sim::sim_name(), env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some(other) => bail!(
            "unexpected argument '{other}' for {}",
            dvalin_sim::sim_name()
        ),
    }
}
