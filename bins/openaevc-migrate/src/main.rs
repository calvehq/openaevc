//! `openaevc-migrate`: offline data-root migrations, run while no daemon holds the root.
//! `genesis` brings Namespaces created before v0.2 under state verification with a paged genesis
//! (AEVC-REC-0006). It never repairs anything; a refused or failed migration is recovered by
//! restoring the confirmed backup.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use openaevc::core::{SystemClock, UuidV7Ids};
use openaevc::protocol::{Digest, NamespaceId};
use openaevc::store::genesis::{self, Options};
use openaevc::store::{SqliteOptions, SqliteStore, GENESIS_PAGE_CAP};

#[derive(Parser, Debug)]
#[command(
    name = "openaevc-migrate",
    version,
    about = "Offline OpenAEVC data-root migrations"
)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Write the paged state genesis of every Namespace that has none (created before v0.2).
    /// With `--plan`, only list them with the journal head to record (read-only).
    Genesis {
        data_root: PathBuf,
        /// List the Namespaces to migrate and their journal heads; change nothing.
        #[arg(long)]
        plan: bool,
        /// The verified pre-migration backup of this root (must exist and be readable).
        #[arg(long)]
        backup_confirmed: Option<PathBuf>,
        /// `<namespace>=<digest>`: the externally anchored or recorded journal head, once per
        /// Namespace to migrate.
        #[arg(long = "head")]
        heads: Vec<String>,
        /// Explicitly take over this interrupted migration (its process must be gone).
        #[arg(long)]
        take_over: Option<String>,
        #[arg(long, default_value_t = GENESIS_PAGE_CAP)]
        page_cap: usize,
    },
    /// Take over, offline, a data root whose ownership record names another host (MA-14,
    /// ADR 0032). Only after confirming that no runtime on that host uses the root any more:
    /// one data root is used from one host at a time, and multi-host writers are unsupported.
    /// The take-over is appended to `locks/takeover.log`.
    TakeOver {
        data_root: PathBuf,
        /// The host named by the refusal, exactly.
        #[arg(long)]
        from: String,
        /// The operator's confirmation that no runtime on that host uses the root any more:
        /// the same host name again.
        #[arg(long, value_name = "HOST")]
        confirm_quiescent: String,
    },
    /// Retire registrations stored before v0.2 under the reserved `aevc.` prefix (plan §13.5,
    /// AEVC-EXT-0019), after genesis. Register each replacement afterwards through the protocol.
    ReservedPrefix {
        data_root: PathBuf,
        #[arg(long)]
        backup_confirmed: PathBuf,
        /// `aevc.x=<replacement id>`, one-to-one, once per registration to retire.
        #[arg(long = "map", required = true)]
        maps: Vec<String>,
    },
}

fn host() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .map(|h| h.trim().to_owned())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "unknown".into())
}

fn parse_head(s: &str) -> Result<(NamespaceId, Digest), String> {
    let (ns, d) = s
        .split_once('=')
        .ok_or_else(|| format!("--head {s}: expected <namespace>=<digest>"))?;
    Ok((
        ns.parse()
            .map_err(|_| format!("--head {s}: bad namespace"))?,
        d.parse().map_err(|_| format!("--head {s}: bad digest"))?,
    ))
}

fn fail(e: openaevc::protocol::ProtocolError) -> String {
    format!("{}: {}", e.code, e.message)
}

fn reserved_prefix(
    data_root: PathBuf,
    backup_confirmed: PathBuf,
    maps: Vec<String>,
) -> Result<String, String> {
    {
        let mut map = BTreeMap::new();
        for m in &maps {
            let (from, to) = m
                .split_once('=')
                .ok_or_else(|| format!("--map {m}: expected aevc.x=<replacement>"))?;
            if map.insert(from.to_owned(), to.to_owned()).is_some() {
                return Err(format!("--map {m}: {from} is mapped twice"));
            }
        }
        let store = SqliteStore::open(&data_root, SqliteOptions::default()).map_err(fail)?;
        let clock = Arc::new(SystemClock);
        let ids = UuidV7Ids::new(clock.clone());
        let opts = openaevc::runtime::reserved::RetireOptions {
            backup_confirmed,
            map,
        };
        let r = openaevc::runtime::reserved::retire_reserved(&store, &ids, clock.as_ref(), &opts)
            .map_err(fail)?;
        serde_json::to_string(&r).map_err(|e| e.to_string())
    }
}

fn run(cli: Cli) -> Result<String, String> {
    let (data_root, plan, backup_confirmed, heads, take_over, page_cap) = match cli.command {
        Cmd::TakeOver {
            data_root,
            from,
            confirm_quiescent,
        } => {
            let opts = SqliteOptions {
                take_over: Some(openaevc::store::TakeOver {
                    quiescence_confirmed: confirm_quiescent == from,
                    from: from.clone(),
                }),
                ..SqliteOptions::default()
            };
            // Opening claims the root for this host; the clean close then releases it.
            drop(SqliteStore::open(&data_root, opts).map_err(fail)?);
            return Ok(serde_json::json!({"taken_over_from": from}).to_string());
        }
        Cmd::ReservedPrefix {
            data_root,
            backup_confirmed,
            maps,
        } => return reserved_prefix(data_root, backup_confirmed, maps),
        Cmd::Genesis {
            data_root,
            plan,
            backup_confirmed,
            heads,
            take_over,
            page_cap,
        } => (
            data_root,
            plan,
            backup_confirmed,
            heads,
            take_over,
            page_cap,
        ),
    };
    let store = SqliteStore::open(&data_root, SqliteOptions::default())
        .map_err(|e| format!("{}: {}", e.code, e.message))?;
    if plan {
        let pending: Vec<_> = genesis::pending(&store)
            .map_err(|e| format!("{}: {}", e.code, e.message))?
            .into_iter()
            .map(|(ns, head)| serde_json::json!({"namespace": ns, "journal_head": head}))
            .collect();
        let owner = genesis::owner(&store).map_err(|e| e.message)?;
        return Ok(serde_json::json!({"pending": pending, "owner": owner}).to_string());
    }
    let backup_confirmed = backup_confirmed.ok_or("--backup-confirmed is required to migrate")?;
    let recorded_heads = heads
        .iter()
        .map(|h| parse_head(h))
        .collect::<Result<BTreeMap<_, _>, _>>()?;
    let opts = Options {
        backup_confirmed,
        recorded_heads,
        take_over,
        page_cap,
        source_schema_version: store.schema_version(),
        host: host(),
    };
    let clock = Arc::new(SystemClock);
    let ids = UuidV7Ids::new(clock.clone());
    let report = genesis::migrate(&store, &ids, clock.as_ref(), &opts)
        .map_err(|e| format!("{}: {}", e.code, e.message))?;
    serde_json::to_string(&report).map_err(|e| e.to_string())
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(out) => {
            println!("{out}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
