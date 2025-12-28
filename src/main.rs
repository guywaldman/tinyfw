mod cli;
mod fw;
mod tun;

use anyhow::Result;
use tracing::{Level, level_filters::LevelFilter};

use crate::{cli::Cli, fw::FwPacketHandler};

fn main() -> Result<()> {
    let args = Cli::parse();

    let max_log_leve = if args.debug { Level::DEBUG } else { Level::INFO };
    tracing_subscriber::fmt()
        .with_target(false)
        .with_level(true)
        .with_max_level(LevelFilter::from_level(max_log_leve))
        .init();

    let mut listener = FwPacketHandler::new(args.config);
    listener.listen()?;

    Ok(())
}
