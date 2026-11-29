//! `apaudit`: the command-line front end of UniFi AP Health Auditor.
//!
//! This file parses the command line, prints what a command returns, and
//! turns the result into an exit code. The work happens in the library
//! crates; `discover_cmd` and `refdb_cmd` only run them and format output.

mod discover_cmd;
mod refdb_cmd;

use std::io::Write;
use std::process::ExitCode;

use chrono::NaiveDate;
use clap::{Parser, Subcommand};

/// The command ran (docs/SPEC.md, "CLI (v0.1)").
const EXIT_OK: u8 = 0;
/// An error, including a mistake on the command line. clap's own code for
/// that is 2, which the spec keeps for `audit --fail-on`.
const EXIT_ERROR: u8 = 1;

/// Audit UniFi access points and give each one a keep, monitor or replace verdict.
#[derive(Debug, Parser)]
#[command(name = "apaudit", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Find UniFi devices on this computer's networks (UDP port 10001).
    Discover(discover_cmd::DiscoverArgs),
    /// Show or check the reference data about AP models.
    #[command(subcommand)]
    Refdb(RefdbCommand),
}

#[derive(Debug, Subcommand)]
enum RefdbCommand {
    /// Print every model in the reference data.
    Show,
    /// Validate the reference data and show how long ago each entry was reviewed.
    Check,
}

/// What a command produced: its main text for stdout, and warnings for stderr.
#[derive(Debug)]
struct Output {
    text: String,
    warnings: Vec<String>,
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            // Help and version go to stdout, mistakes to stderr. If writing
            // fails there is nowhere left to report it, so the result is ignored.
            let _ = error.print();
            return ExitCode::from(usage_exit_code(&error));
        }
    };
    let output = match run(cli) {
        Ok(output) => output,
        Err(error) => {
            write_stderr(&format!("error: {error:#}"));
            return ExitCode::from(EXIT_ERROR);
        }
    };
    if let Err(error) = write_stdout(&output.text) {
        write_stderr(&format!("error: could not write the output: {error}"));
        return ExitCode::from(EXIT_ERROR);
    }
    for warning in &output.warnings {
        write_stderr(&format!("warning: {warning}"));
    }
    ExitCode::from(EXIT_OK)
}

/// `--help` and `--version` are not errors, so they exit 0. Everything else
/// clap rejects is a mistake on the command line, so it exits 1.
fn usage_exit_code(error: &clap::Error) -> u8 {
    if error.use_stderr() {
        EXIT_ERROR
    } else {
        EXIT_OK
    }
}

fn run(cli: Cli) -> anyhow::Result<Output> {
    match cli.command {
        Command::Discover(args) => discover_cmd::discover(&args),
        Command::Refdb(RefdbCommand::Show) => refdb_cmd::show(),
        Command::Refdb(RefdbCommand::Check) => refdb_cmd::check(today()),
    }
}

/// Today's date in UTC. The reference data allows for the one-day difference
/// between UTC and the maintainer's local date.
fn today() -> NaiveDate {
    chrono::Utc::now().date_naive()
}

/// Writes text to stdout. Unlike `println!`, which panics when stdout is
/// closed, this returns the error so the tool can exit with code 1.
fn write_stdout(text: &str) -> std::io::Result<()> {
    writeln!(std::io::stdout().lock(), "{text}")
}

/// Writes a message to stderr. If even that fails, there is nowhere left to
/// report it, so the result is ignored.
fn write_stderr(text: &str) {
    let _ = writeln!(std::io::stderr().lock(), "{text}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;
    use clap::error::ErrorKind;

    /// The exit code `main` would use for these arguments, if clap rejects them.
    fn exit_code_for(args: &[&str]) -> u8 {
        let error = Cli::try_parse_from(args).unwrap_err();
        usage_exit_code(&error)
    }

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn refdb_show_and_check_parse() {
        let cli = Cli::try_parse_from(["apaudit", "refdb", "show"]).unwrap();
        assert!(matches!(cli.command, Command::Refdb(RefdbCommand::Show)));
        let cli = Cli::try_parse_from(["apaudit", "refdb", "check"]).unwrap();
        assert!(matches!(cli.command, Command::Refdb(RefdbCommand::Check)));
    }

    #[test]
    fn discover_options_parse() {
        let cli = Cli::try_parse_from(["apaudit", "discover"]).unwrap();
        let Command::Discover(args) = cli.command else {
            panic!("expected discover");
        };
        assert_eq!(args.timeout, 3);
        assert!(args.interfaces.is_empty());
        assert!(!args.dump);

        let cli = Cli::try_parse_from([
            "apaudit",
            "discover",
            "--timeout",
            "30",
            "--interface",
            "Ethernet",
            "--interface",
            "Wi-Fi",
            "--dump",
        ])
        .unwrap();
        let Command::Discover(args) = cli.command else {
            panic!("expected discover");
        };
        assert_eq!(args.timeout, 30);
        assert_eq!(args.interfaces, ["Ethernet", "Wi-Fi"]);
        assert!(args.dump);
    }

    #[test]
    fn a_timeout_outside_1_to_30_seconds_exits_1() {
        for bad in ["0", "31", "-1", "three"] {
            assert_eq!(
                exit_code_for(&["apaudit", "discover", "--timeout", bad]),
                1,
                "{bad}"
            );
        }
    }

    #[test]
    fn the_dump_option_is_hidden_from_help() {
        let mut command = Cli::command();
        let help = command
            .find_subcommand_mut("discover")
            .unwrap()
            .render_help()
            .to_string();
        assert!(help.contains("--timeout"));
        assert!(help.contains("--interface"));
        assert!(!help.contains("--dump"));
    }

    #[test]
    fn help_exits_0() {
        let error = Cli::try_parse_from(["apaudit", "--help"]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::DisplayHelp);
        assert_eq!(exit_code_for(&["apaudit", "--help"]), 0);
        assert_eq!(exit_code_for(&["apaudit", "refdb", "--help"]), 0);
        assert_eq!(exit_code_for(&["apaudit", "refdb", "check", "-h"]), 0);
    }

    #[test]
    fn version_exits_0() {
        let error = Cli::try_parse_from(["apaudit", "--version"]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::DisplayVersion);
        assert_eq!(exit_code_for(&["apaudit", "--version"]), 0);
        assert_eq!(exit_code_for(&["apaudit", "-V"]), 0);
    }

    #[test]
    fn usage_mistakes_exit_1() {
        assert_eq!(exit_code_for(&["apaudit", "--no-such-flag"]), 1);
        assert_eq!(exit_code_for(&["apaudit", "no-such-command"]), 1);
        assert_eq!(exit_code_for(&["apaudit", "refdb", "delete"]), 1);
    }

    #[test]
    fn a_missing_command_exits_1() {
        assert_eq!(exit_code_for(&["apaudit"]), 1);
        assert_eq!(exit_code_for(&["apaudit", "refdb"]), 1);
    }
}
