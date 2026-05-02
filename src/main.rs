use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tracing::info;

mod network;
mod protocol;
mod storage;

#[derive(Parser)]
#[command(name = "dkls23ctl", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a new threshold ECDSA key (DKG protocol)
    Keygen {
        #[arg(short = 't', long, default_value_t = 0)]
        t: u8,
        #[arg(short = 'n', long, default_value_t = 0)]
        n: u8,
        #[arg(long)]
        peer_id: String,
        #[arg(long)]
        key_id: String,
    },
    /// Show the public key for a given key_id
    Pubkey {
        #[arg(long)]
        key_id: String,
    },
    /// Sign a message using a threshold key share
    Sign {
        #[arg(long)]
        key_id: String,
        #[arg(long)]
        peer_id: String,
        #[arg(long)]
        msg: String,
    },
    /// Reshare an existing key with new t-of-n parameters
    Reshare {
        #[arg(long)]
        peer_id: String,
        #[arg(long)]
        key_id: String,
        #[arg(short = 't', long)]
        t: u8,
        #[arg(short = 'n', long)]
        n: u8,
    },
    /// Verify a signature for a given message and key
    Verify {
        #[arg(long)]
        key_id: String,
        #[arg(long)]
        msg: String,
        #[arg(long)]
        signature: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        Command::Keygen { mut t, mut n, peer_id, key_id } => {
            if n == 0 { n = t; }
            if t == 0 { t = n; }
            if t == 0 { t = 1; n = 1; }
            if n == 0 { n = t; }
            if t > n {
                anyhow::bail!("threshold t ({t}) must be <= n ({n})");
            }
            if n == 1 || t == 1 {
                t = 1;
                n = 1;
            }
            info!("keygen: t={t}, n={n}, peer_id={peer_id}, key_id={key_id}");

            if n == 1 {
                protocol::keygen_singleton(&key_id, &peer_id).await
                    .context("singleton keygen failed")?;
            } else {
                protocol::keygen_distributed(t, n, &key_id, &peer_id).await
                    .context("distributed keygen failed")?;
            }
        }
        Command::Pubkey { key_id } => {
            let pk = storage::load_pubkey(&key_id)?;
            println!("{pk}");
        }
        Command::Sign { key_id, peer_id, msg } => {
            let (r_hex, s_hex) = protocol::sign_distributed(&key_id, &peer_id, &msg)
                .await
                .context("distributed signing failed")?;
            println!("{}", format!("{r_hex}{s_hex}"));
        }
        Command::Reshare { peer_id, key_id, t, n } => {
            info!("reshare: t={t}, n={n}, peer_id={peer_id}, key_id={key_id}");
            protocol::reshare_distributed(t, n, &key_id, &peer_id)
                .await
                .context("reshare failed")?;
        }
        Command::Verify { key_id, msg, signature } => {
            let valid = protocol::verify_signature(&key_id, &msg, &signature)
                .context("verification failed")?;
            if valid {
                println!("Signature is VALID");
            } else {
                println!("Signature is INVALID");
                std::process::exit(1);
            }
        }
    }

    Ok(())
}
