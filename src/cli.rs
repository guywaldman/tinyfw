use std::path::PathBuf;

use clap::Parser;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CliError {}

#[derive(Debug, Parser)]
pub struct CliArgs {
    /// Enable debug logging
    #[clap(short, long, action=clap::ArgAction::SetFalse)]
    pub debug: bool,

    /// Path to the FW configuration file (defaults to "fw.json")
    #[clap(short, long, default_value = "fw.json")]
    pub config: PathBuf,
}

pub struct Cli {}

impl Cli {
    pub fn parse() -> CliArgs {
        CliArgs::parse()
    }
}
