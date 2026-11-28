//! `apaudit`: the command-line front end of UniFi AP Health Auditor.
//!
//! Milestone M0 sets up the command shell only. The subcommands
//! (`refdb`, `discover`, `sites`, `audit`, `explain`) arrive from M1 onward.

use clap::Parser;

/// Audit UniFi access points and give each one a keep, monitor or replace verdict.
#[derive(Debug, Parser)]
#[command(name = "apaudit", version)]
struct Cli {}

fn main() {
    let _cli = Cli::parse();
    println!(
        "apaudit {}: no commands yet. Run `apaudit --help`.",
        env!("CARGO_PKG_VERSION")
    );
}

#[cfg(test)]
mod tests {
    use super::Cli;
    use clap::error::ErrorKind;
    use clap::{CommandFactory, Parser};

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn version_flag_prints_version() {
        let result = Cli::try_parse_from(["apaudit", "--version"]);
        let kind = result.err().map(|error| error.kind());
        assert_eq!(kind, Some(ErrorKind::DisplayVersion));
    }

    #[test]
    fn unknown_argument_is_rejected() {
        let result = Cli::try_parse_from(["apaudit", "--no-such-flag"]);
        let kind = result.err().map(|error| error.kind());
        assert_eq!(kind, Some(ErrorKind::UnknownArgument));
    }
}
