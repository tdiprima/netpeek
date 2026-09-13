use clap::{Parser, Subcommand};

mod audit;
mod baseline;
mod connection;
mod process;
mod tui;
mod watch;

#[derive(Parser)]
#[command(
    name = "netpeek",
    version,
    about = "Security-aware network connection viewer"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,

    /// Run in audit mode (non-interactive)
    #[arg(long)]
    audit: bool,
}

#[derive(Subcommand)]
enum Command {
    /// Save or check network baseline
    Baseline {
        #[command(subcommand)]
        action: BaselineAction,
    },
    /// Watch connections in real-time
    Watch,
}

#[derive(Subcommand)]
enum BaselineAction {
    /// Save current listening services as baseline
    Save,
    /// Check current state against saved baseline
    Check,
}

fn main() -> anyhow::Result<()> {
    if !cfg!(target_os = "linux") {
        eprintln!("NetPeek requires Linux (/proc filesystem).");
        std::process::exit(1);
    }

    let cli = Cli::parse();

    if cli.audit {
        return audit::run();
    }

    match cli.command {
        Some(Command::Baseline { action }) => match action {
            BaselineAction::Save => baseline::save(),
            BaselineAction::Check => baseline::check(),
        },
        Some(Command::Watch) => watch::run(),
        None => tui::run(),
    }
}
