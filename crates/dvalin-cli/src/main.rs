//! Command-line entrypoint for Dvalin (`dvalin`).

use std::io::{self, Write};
use std::process::ExitCode;

use anyhow::Result;
use clap::Parser;
use dvalin_cli::{Cli, OutputMode, exit_code_to_u8, format_error_output, run_command};
use dvalin_proto::v1::CliExitCode;

#[tokio::main]
async fn main() -> Result<ExitCode> {
    let raw_args: Vec<String> = std::env::args().collect();
    let cli = match Cli::try_parse_from(&raw_args) {
        Ok(cli) => cli,
        Err(err) => {
            if !err.use_stderr() {
                err.print()?;
                return Ok(ExitCode::from(exit_code_to_u8(CliExitCode::Success)));
            }

            let wants_json = raw_args.iter().any(|arg| arg == "--json");
            let wants_ndjson = raw_args.iter().any(|arg| arg == "--ndjson");
            if let Ok(mode) = OutputMode::from_flags(wants_json, wants_ndjson)
                && mode != OutputMode::Human
            {
                let cli_err = dvalin_cli::CliError::InvalidInput(err.to_string().trim().to_owned());
                let (stdout, _) = format_error_output(mode, "cli", &cli_err)?;
                io::stdout().write_all(stdout.as_bytes())?;
                io::stdout().flush()?;
            } else {
                err.print()?;
            }
            return Ok(ExitCode::from(exit_code_to_u8(CliExitCode::InvalidInput)));
        }
    };

    let execution = run_command(cli).await;
    if !execution.stdout.is_empty() {
        let mut out = io::stdout().lock();
        out.write_all(execution.stdout.as_bytes())?;
        out.flush()?;
    }
    if !execution.stderr.is_empty() {
        let mut err = io::stderr().lock();
        err.write_all(execution.stderr.as_bytes())?;
        err.flush()?;
    }

    Ok(ExitCode::from(exit_code_to_u8(execution.exit_code)))
}
