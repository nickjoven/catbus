use anyhow::{anyhow, Context, Result};
use clap::{Args, Parser, Subcommand};
use ket_cas::{Cid, Store as CasStore};
use ket_cdom::{CdomSnapshot, Symbol};
use ket_dag::{Dag, DagNode, NodeKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{ExitCode, ExitStatus};
use tempfile::NamedTempFile;
use tracing::{info, warn};
use walkdir::WalkDir;

mod project;

#[derive(Parser, Debug)]
#[command(
    name = "catbus",
    about = "CLI for agent handoffs powered by ket",
    long_about = None
)]
struct Cli {
    /// Path to .ket directory (env: KET_HOME)
    #[arg(long, global = true, env = "KET_HOME")]
    ket_home: Option<PathBuf>,

    /// Emit JSON output where available
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Initialize a ket store at --ket-home (default: .ket in current dir)
    Init(InitArgs),
    /// Create a handoff packet and store it in ket
    Pack(PackArgs),
    /// Retrieve a handoff packet by CID
    Unpack(UnpackArgs),
    /// List known handoff packets (best effort)
    List(ListArgs),
    /// Show a handoff packet by CID
    Show(ShowArgs),
    /// Diff two handoff packets
    Diff(DiffArgs),
    /// Render a handoff packet as a prompt-friendly block
    Handoff(HandoffArgs),
    /// Validate a handoff packet against required fields
    Validate(ValidateArgs),
    /// Validate + emit handoff and then run a command
    Guard(GuardArgs),
    /// Compile a warrant-aware working context from a ket.audit/v1 report
    /// (--audit-json, or a live `ket dag audit` where the ket build has it)
    Project(ProjectArgs),
    /// Report bytes and estimated tokens: handoff block vs. the full artifacts
    Stats(StatsArgs),
    /// Garbage-collect unreferenced packet blobs (noop placeholder)
    Gc,
}

#[derive(Args, Debug)]
struct InitArgs {
    /// Skip SQL (Dolt) initialization
    #[arg(long)]
    no_sql: bool,
}

#[derive(Args, Debug)]
struct PackArgs {
    /// A short title for the handoff
    #[arg(long)]
    title: Option<String>,

    /// Required summary (keep it short)
    #[arg(long)]
    summary: String,

    /// Agent name for provenance
    #[arg(long, default_value = "human")]
    agent: String,

    /// Parent node CID(s) to link to
    #[arg(long)]
    parent: Vec<String>,

    /// Add file(s) to CAS and attach by name
    #[arg(long)]
    file: Vec<PathBuf>,

    /// Metadata key=value (repeatable)
    #[arg(long)]
    meta: Vec<String>,

    /// Generate a CDOM bundle from provided files/dirs
    #[arg(long, conflicts_with = "cdom_cid")]
    cdom: bool,

    /// Additional file/dir path(s) to scan for CDOM (repeatable)
    #[arg(long)]
    cdom_path: Vec<PathBuf>,

    /// Attach an existing CDOM bundle by CID
    #[arg(long)]
    cdom_cid: Option<String>,
}

#[derive(Args, Debug)]
struct UnpackArgs {
    /// CID of the handoff packet node
    cid: String,

    /// Optional output directory to materialize artifacts
    #[arg(long)]
    out_dir: Option<PathBuf>,
}

#[derive(Args, Debug)]
struct ListArgs {
    /// Maximum number of packets to return
    #[arg(long, default_value_t = 50)]
    limit: usize,
}

#[derive(Args, Debug)]
struct ShowArgs {
    /// CID of the handoff packet node
    cid: String,
}

#[derive(Args, Debug)]
struct DiffArgs {
    /// First packet CID
    left: String,
    /// Second packet CID
    right: String,
}

#[derive(Args, Debug)]
struct HandoffArgs {
    /// CID of the handoff packet node
    cid: String,

    /// Output as JSON
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct ValidateArgs {
    /// CID of the handoff packet node
    cid: String,

    /// Require at least one artifact
    #[arg(long)]
    require_artifacts: bool,

    /// Require a CDOM reference
    #[arg(long)]
    require_cdom: bool,
}

#[derive(Args, Debug)]
struct GuardArgs {
    /// CID of the handoff packet node (or set CATBUS_CID)
    #[arg(long)]
    cid: Option<String>,

    /// Require at least one artifact
    #[arg(long)]
    require_artifacts: bool,

    /// Require a CDOM reference
    #[arg(long)]
    require_cdom: bool,

    /// Optional warrant policy for live projection gating ('mechanical', 'model-consensus', path, or CID)
    #[arg(long)]
    policy: Option<String>,

    /// Optional precomputed ket.audit/v1 JSON file for projection gating. The
    /// report already names its policy and scope, so this cannot be combined
    /// with the options that drive a live `ket dag audit`.
    #[arg(long, conflicts_with_all = ["policy", "project_all", "project_roots", "support", "required_context"])]
    audit_json: Option<PathBuf>,

    /// Path to ket executable when running live `ket dag audit` (env: KET_BIN).
    /// Needs a ket build with the evaluation-warrant audit; no tagged ket
    /// release has it (checked up to v0.3.0). Not used with --audit-json.
    #[arg(long, default_value = "ket", env = "KET_BIN")]
    ket: String,

    /// Project the entire ket store (with --policy)
    #[arg(long)]
    project_all: bool,

    /// Root DAG node CID(s) to project (repeatable, with --policy)
    #[arg(long = "project-root")]
    project_roots: Vec<String>,

    /// Support rule override forwarded to `ket dag audit` ('all' or 'any')
    #[arg(long, value_parser = ["all", "any"])]
    support: Option<String>,

    /// Required context_cid forwarded to `ket dag audit`
    #[arg(long)]
    required_context: Option<String>,

    /// Maximum UTF-8 bytes to inline per standing node in the projection
    #[arg(long, default_value_t = 4096)]
    max_inline_bytes: usize,

    /// Refuse to launch the command if any node is contested (Context Clash)
    #[arg(long)]
    fail_on_clash: bool,

    /// Command to run after validation and handoff output. It receives
    /// CATBUS_CID, CATBUS_HANDOFF_FILE (always) and CATBUS_HANDOFF (the block,
    /// only when it is under 64 KiB), plus CATBUS_PROJECTION_FILE/CATBUS_PROJECTION
    /// when a projection is requested (--policy, --audit-json, --project-all,
    /// --project-root or --fail-on-clash), and its exit status is relayed.
    #[arg(last = true)]
    cmd: Vec<String>,
}

#[derive(Args, Debug)]
struct ProjectArgs {
    /// Root DAG node CID(s) to project
    roots: Vec<String>,

    /// Project every non-evaluation node in the ket store
    #[arg(long, conflicts_with = "roots")]
    all: bool,

    /// Warrant policy: 'mechanical', 'model-consensus', a JSON file path, or a CAS CID
    #[arg(long, default_value = "mechanical")]
    policy: String,

    /// Optional support rule override ('all' or 'any')
    #[arg(long, value_parser = ["all", "any"])]
    support: Option<String>,

    /// Optional required context_cid override for freshness checking
    #[arg(long)]
    required_context: Option<String>,

    /// Read a precomputed ket.audit/v1 JSON file instead of invoking `ket dag
    /// audit`. The report already names its policy and scope, so this cannot
    /// be combined with roots, --all, --policy, --support or --required-context.
    #[arg(long, conflicts_with_all = ["roots", "all", "policy", "support", "required_context"])]
    audit_json: Option<PathBuf>,

    /// Path to ket executable (env: KET_BIN). Needs a ket build with the
    /// evaluation-warrant audit (`ket dag audit`); no tagged ket release has
    /// it (checked up to v0.3.0). Not used with --audit-json.
    #[arg(long, default_value = "ket", env = "KET_BIN")]
    ket: String,

    /// Maximum UTF-8 bytes to inline per standing node (larger blobs stay reference-only)
    #[arg(long, default_value_t = 4096)]
    max_inline_bytes: usize,

    /// Exit with error if any node is contested (Context Clash)
    #[arg(long)]
    fail_on_clash: bool,

    /// Store the compiled catbus.projection/v1 blob in CAS and create a context DAG node
    #[arg(long)]
    pack: bool,

    /// Agent name used when --pack stores a projection node
    #[arg(long, default_value = "catbus")]
    agent: String,
}

#[derive(Args, Debug)]
struct StatsArgs {
    /// CID of the handoff packet node
    cid: String,
}

/// The content-addressed handoff blob. It is a pure function of its inputs:
/// no wall-clock time lives here, so packing the same context twice dedups to
/// one content CID. Provenance time lives on the DAG node (`node.timestamp`).
#[derive(Debug, Serialize, Deserialize)]
struct HandoffPacket {
    version: u32,
    title: Option<String>,
    summary: String,
    artifacts: Vec<ArtifactRef>,
    meta: BTreeMap<String, String>,
    cdom: Option<CdomRef>,
}

#[derive(Debug, Serialize, Deserialize)]
struct ArtifactRef {
    name: String,
    cid: Cid,
}

#[derive(Debug, Serialize, Deserialize)]
struct CdomRef {
    cid: Cid,
    format: String,
    file_count: usize,
    symbol_count: usize,
}

/// The content-addressed CDOM bundle. Like `HandoffPacket`, it carries no
/// wall-clock time: scanning the same files twice must dedup to one bundle CID,
/// which in turn keeps the packet that points at it deterministic.
#[derive(Debug, Serialize, Deserialize)]
struct CdomBundleV1 {
    version: u32,
    generator: String,
    files: Vec<CdomFile>,
    totals: Totals,
}

#[derive(Debug, Serialize, Deserialize)]
struct CdomFile {
    path: String,
    language: String,
    content_cid: Cid,
    symbols: Vec<Symbol>,
    symbol_counts: BTreeMap<String, usize>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Totals {
    files: usize,
    symbols: usize,
}

fn main() -> Result<ExitCode> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cli = Cli::parse();
    let ket_home = ket_dir(&cli.ket_home);

    // `guard` is the one command whose exit status belongs to someone else:
    // it relays the child's. Everything else is 0 or an error.
    match cli.command {
        Command::Init(args) => cmd_init(&ket_home, args, cli.json),
        Command::Pack(args) => cmd_pack(&ket_home, args, cli.json),
        Command::Unpack(args) => cmd_unpack(&ket_home, args, cli.json),
        Command::List(args) => cmd_list(&ket_home, args, cli.json),
        Command::Show(args) => cmd_show(&ket_home, args, cli.json),
        Command::Diff(args) => cmd_diff(&ket_home, args, cli.json),
        Command::Handoff(args) => cmd_handoff(&ket_home, args, cli.json),
        Command::Validate(args) => cmd_validate(&ket_home, args, cli.json),
        Command::Guard(args) => return cmd_guard(&ket_home, args, cli.json),
        Command::Project(args) => cmd_project(&ket_home, args, cli.json),
        Command::Stats(args) => cmd_stats(&ket_home, args, cli.json),
        Command::Gc => cmd_gc(&ket_home, cli.json),
    }?;
    Ok(ExitCode::SUCCESS)
}

fn cmd_init(base: &Path, args: InitArgs, json: bool) -> Result<()> {
    let cas_dir = base.join("cas");
    fs::create_dir_all(base).context("create ket home")?;
    CasStore::init(&cas_dir).context("init cas")?;

    if !args.no_sql {
        let db_path = base.join("ket.db");
        match ket_sql::DoltDb::init(&db_path) {
            Ok(_) => info!("initialized dolt at {}", db_path.display()),
            Err(e) => {
                warn!("dolt init failed: {e}");
                warn!("continuing without SQL; pass --no-sql to silence");
            }
        }
    }

    if json {
        let payload = serde_json::json!({
            "ket_home": base.display().to_string(),
            "cas": cas_dir.display().to_string(),
            "sql": if args.no_sql { "skipped" } else { "attempted" }
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!("Initialized catbus at {}", base.display());
    }
    Ok(())
}

/// A sealed packet: the content blob CID, the DAG node CID, and the node
/// itself (needed to mirror the node to Dolt after the write).
struct Packed {
    node_cid: Cid,
    content_cid: Cid,
    node: DagNode,
}

/// Validate the inputs, write the artifacts + packet blob + node to CAS, and
/// return the sealed CIDs. This is the pure content path: no printing, no log.
/// Because the packet blob carries no wall-clock time, packing the same inputs
/// twice yields the same `content_cid` (the node CIDs still differ by their
/// timestamps).
fn build_and_store_packet(base: &Path, args: &PackArgs) -> Result<Packed> {
    // A packet whose summary is empty would mint successfully and then be
    // rejected by catbus's own `validate`; refuse it here instead.
    if args.summary.trim().is_empty() {
        return Err(anyhow!("--summary must not be empty"));
    }

    let cas = open_cas(base)?;
    let dag = Dag::new(&cas);

    // Refuse dangling references before writing anything: a packet that
    // points at a CID the store does not have would pass a presence-only
    // check and fail later, at `stats` or on the consuming side.
    let parents = args
        .parent
        .iter()
        .map(|p| {
            let cid = stored_cid(&cas, p, "--parent")?;
            dag.get_node(&cid)
                .with_context(|| format!("--parent {p}: stored, but not a DAG node"))?;
            Ok(cid)
        })
        .collect::<Result<Vec<Cid>>>()?;
    let cdom_cid = args
        .cdom_cid
        .as_deref()
        .map(|c| stored_cid(&cas, c, "--cdom-cid"))
        .transpose()?;
    // A `--cdom-cid` must point at a bundle catbus actually wrote, not any blob
    // that happens to be in the store: load it and require it to parse as the
    // CDOM bundle shape. Otherwise the packet advertises a "cdom" that later
    // reads (and `validate --require-cdom`) cannot make sense of.
    if let Some(cid) = &cdom_cid {
        let bytes = cas
            .get(cid)
            .with_context(|| format!("--cdom-cid {cid}: read bundle"))?;
        serde_json::from_slice::<CdomBundleV1>(&bytes)
            .with_context(|| format!("--cdom-cid {cid}: not a catbus CDOM bundle"))?;
    }

    let mut artifacts = Vec::new();
    for path in &args.file {
        let name = path_to_name(path)?;
        let cid = cas
            .put_file(path)
            .with_context(|| format!("put file {}", path.display()))?;
        artifacts.push(ArtifactRef { name, cid });
    }

    let mut meta = parse_meta(&args.meta)?;
    meta.insert("catbus_packet".into(), "true".into());

    let cdom = if let Some(cid) = cdom_cid {
        Some(CdomRef {
            cid,
            format: "catbus.cdom.v1".to_string(),
            file_count: 0,
            symbol_count: 0,
        })
    } else if args.cdom || !args.cdom_path.is_empty() {
        Some(generate_cdom_bundle(&cas, &args.file, &args.cdom_path)?)
    } else {
        None
    };

    let packet = HandoffPacket {
        version: 1,
        title: args.title.clone(),
        summary: args.summary.clone(),
        artifacts,
        meta,
        cdom,
    };

    let packet_bytes = serde_json::to_vec_pretty(&packet)?;
    let content_cid = cas.put(&packet_bytes)?;
    let node = DagNode::new(NodeKind::Context, parents, content_cid.clone(), &args.agent)
        .with_meta("catbus_packet", "true");
    let node_cid = dag.put_node(&node)?;

    Ok(Packed {
        node_cid,
        content_cid,
        node,
    })
}

fn cmd_pack(base: &Path, args: PackArgs, json: bool) -> Result<()> {
    let Packed {
        node_cid,
        content_cid,
        node,
    } = build_and_store_packet(base, &args)?;

    // The node is stored at this point. Print its CIDs before touching the
    // side mirrors: a read-only or full `<ket_home>/log`, or an absent or
    // locked Dolt db, must not hide a write that already happened, nor turn it
    // into a failed command.
    if json {
        let payload = serde_json::json!({
            "node_cid": node_cid,
            "content_cid": content_cid
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!("node: {node_cid}");
        println!("content: {content_cid}");
    }

    // Keep ket's own SQL projection in step with the write, exactly as
    // `ket dag create` does. Without it the node is absent from `dag_nodes` and
    // its parent edges are missing from `dag_edges` until a manual `ket repair`,
    // leaving `ket verify-projection` dirty. Best-effort: the node is already
    // sealed in CAS, so a missing or locked Dolt db warns, it does not fail.
    if let Err(e) = project_node_to_dolt(base, &node_cid, &node) {
        warn!("packet {node_cid} stored, but projecting it to Dolt failed: {e:#}");
    }
    if let Err(e) = append_log(base, "dag:create", &format!("{node_cid} (catbus pack)")) {
        warn!("packet {node_cid} stored, but appending to the ket log failed: {e:#}");
    }
    Ok(())
}

/// Mirror a freshly-sealed node to the Dolt SQL projection, exactly as ket's
/// own `dag create` does: the node row plus one edge per parent, derived from
/// the sealed node's `parent_links()`. A no-op when no Dolt db is present.
/// Idempotent — ket-sql uses `INSERT IGNORE`, so re-running a pack does not
/// double-write.
fn project_node_to_dolt(base: &Path, node_cid: &Cid, node: &DagNode) -> Result<()> {
    let db_path = base.join("ket.db");
    if !db_path.join(".dolt").exists() {
        // No SQL mirror to keep in sync (init ran with --no-sql, or dolt was
        // unavailable). Nothing to do; not a failure.
        return Ok(());
    }
    let db = ket_sql::DoltDb::open(db_path).context("open dolt db")?;
    let parent_refs: Vec<(&str, i32, &str)> = node
        .parent_links()
        .enumerate()
        .map(|(i, (cid, kind))| (cid.as_str(), i as i32, kind.as_str()))
        .collect();
    db.sync_dag_node(
        node_cid.as_str(),
        &node.kind.to_string(),
        &node.agent,
        &node.timestamp,
        node.output_cid.as_str(),
        "",
        &parent_refs,
        node.schema_cid.as_ref().map(|c| c.as_str()),
    )
    .context("sync dag node to dolt")?;
    Ok(())
}

fn cmd_unpack(base: &Path, args: UnpackArgs, json: bool) -> Result<()> {
    let cas = open_cas(base)?;
    let dag = Dag::new(&cas);

    let node = dag
        .get_node(&Cid::from(args.cid.as_str()))
        .context("get node")?;
    let packet = load_packet(&cas, &node)?;

    if let Some(out_dir) = args.out_dir {
        materialize_artifacts(&cas, &packet, &out_dir)?;
    }

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&packet_json_with_time(&node, &packet)?)?
        );
    } else {
        print_packet(&args.cid, &node, &packet);
    }
    Ok(())
}

fn cmd_list(base: &Path, args: ListArgs, json: bool) -> Result<()> {
    let cas = open_cas(base)?;

    let mut results = Vec::new();
    for cid in cas.list().context("list cas")? {
        if results.len() >= args.limit {
            break;
        }
        let data = match cas.get(&cid) {
            Ok(d) => d,
            Err(_) => continue,
        };
        let node = match DagNode::from_bytes(&data) {
            Ok(n) => n,
            Err(_) => continue,
        };
        if node.get_meta("catbus_packet") == Some("true") {
            let packet = load_packet(&cas, &node).ok();
            results.push((cid, node, packet));
        }
    }

    if json {
        let items: Vec<_> = results
            .into_iter()
            .map(|(cid, node, packet)| {
                serde_json::json!({
                    "node_cid": cid,
                    "output_cid": node.output_cid,
                    "agent": node.agent,
                    "timestamp": node.timestamp,
                    "cdom": packet.and_then(|p| p.cdom).map(|c| serde_json::json!({
                        "cid": c.cid,
                        "format": c.format,
                        "file_count": c.file_count,
                        "symbol_count": c.symbol_count
                    })),
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&items)?);
    } else if results.is_empty() {
        println!("No packets found.");
    } else {
        for (cid, node, packet) in results {
            let cdom_hint = match packet.and_then(|p| p.cdom) {
                Some(c) => format!(" cdom:{}f/{}s", c.file_count, c.symbol_count),
                None => String::new(),
            };
            println!("{cid}  {}  {}{}", node.agent, node.timestamp, cdom_hint);
        }
    }
    Ok(())
}

fn cmd_show(base: &Path, args: ShowArgs, json: bool) -> Result<()> {
    let cas = open_cas(base)?;
    let dag = Dag::new(&cas);
    let node = dag
        .get_node(&Cid::from(args.cid.as_str()))
        .context("get node")?;
    let packet = load_packet(&cas, &node)?;

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&packet_json_with_time(&node, &packet)?)?
        );
    } else {
        print_packet(&args.cid, &node, &packet);
    }
    Ok(())
}

fn cmd_diff(base: &Path, args: DiffArgs, json: bool) -> Result<()> {
    let cas = open_cas(base)?;
    let dag = Dag::new(&cas);

    let left_node = dag.get_node(&Cid::from(args.left.as_str()))?;
    let right_node = dag.get_node(&Cid::from(args.right.as_str()))?;
    let left = load_packet(&cas, &left_node)?;
    let right = load_packet(&cas, &right_node)?;

    let diff = diff_packets(&left, &right);

    if json {
        println!("{}", serde_json::to_string_pretty(&diff)?);
    } else {
        println!("Summary changed: {}", diff.summary_changed);
        println!("CDOM changed: {}", diff.cdom_changed);
        if diff.title_changed {
            println!(
                "Title: {:?} -> {:?}",
                diff.left_title.as_deref(),
                diff.right_title.as_deref()
            );
        }
        if !diff.added.is_empty() {
            println!("Added artifacts:");
            for name in diff.added {
                println!("  + {name}");
            }
        }
        if !diff.removed.is_empty() {
            println!("Removed artifacts:");
            for name in diff.removed {
                println!("  - {name}");
            }
        }
        if !diff.changed.is_empty() {
            println!("Changed artifacts:");
            for name in diff.changed {
                println!("  * {name}");
            }
        }
    }
    Ok(())
}

fn cmd_handoff(base: &Path, args: HandoffArgs, json: bool) -> Result<()> {
    let cas = open_cas(base)?;
    let dag = Dag::new(&cas);
    let node = dag
        .get_node(&Cid::from(args.cid.as_str()))
        .context("get node")?;
    let packet = load_packet(&cas, &node)?;

    if json || args.json {
        let payload = serde_json::json!({
            "node_cid": args.cid,
            "agent": node.agent,
            "timestamp": node.timestamp,
            "parents": node.parents,
            "packet": packet,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }

    print!("{}", render_handoff(&args.cid, &node, &packet));
    Ok(())
}

/// The prompt-friendly block a consuming model reads. This is the *whole*
/// context transfer: everything else is reachable by CID from here, so its
/// size is what a handoff costs in tokens.
fn render_handoff(node_cid: &str, node: &DagNode, packet: &HandoffPacket) -> String {
    let mut out = String::new();
    out.push_str("--- CATBUS HANDOFF ---\n");
    out.push_str(&format!("node: {node_cid}\n"));
    out.push_str(&format!("agent: {}\n", node.agent));
    out.push_str(&format!("timestamp: {}\n", node.timestamp));
    if !node.parents.is_empty() {
        out.push_str("parents:\n");
        for parent in &node.parents {
            out.push_str(&format!("- {parent}\n"));
        }
    }
    out.push_str("summary:\n");
    out.push_str(&format!("{}\n", packet.summary));
    if let Some(cdom) = &packet.cdom {
        out.push_str(&format!(
            "cdom: {} ({} files, {} symbols)\n",
            cdom.cid, cdom.file_count, cdom.symbol_count
        ));
    }
    if !packet.artifacts.is_empty() {
        out.push_str("artifacts:\n");
        for artifact in &packet.artifacts {
            out.push_str(&format!("- {} {}\n", artifact.name, artifact.cid));
        }
    }
    out.push_str("rules:\n");
    out.push_str("- do not recompute context already in this handoff\n");
    out.push_str("- if something is missing, request an updated handoff packet\n");
    out
}

/// Rough token estimate. Tokenizers differ per model; ~4 bytes per token is
/// the usual rule of thumb for English prose and source code, and it is
/// enough to show the *ratio* between a handoff and the context it replaces.
const BYTES_PER_TOKEN: usize = 4;

fn estimate_tokens(bytes: usize) -> usize {
    bytes.div_ceil(BYTES_PER_TOKEN)
}

#[derive(Debug, Serialize)]
struct SizeRow {
    name: String,
    bytes: usize,
    est_tokens: usize,
}

impl SizeRow {
    fn new(name: impl Into<String>, bytes: usize) -> Self {
        SizeRow {
            name: name.into(),
            bytes,
            est_tokens: estimate_tokens(bytes),
        }
    }
}

#[derive(Debug, Serialize)]
struct PacketStats {
    handoff_block: SizeRow,
    packet_json: SizeRow,
    cdom_bundle: Option<SizeRow>,
    artifacts: Vec<SizeRow>,
    artifacts_total: SizeRow,
    /// full artifacts ÷ handoff block — how many times cheaper the handoff is
    /// than re-sending the artifacts it points to. The CDOM bundle is listed
    /// but not counted: the handoff points at it, it does not replace it.
    /// `None` when the packet has no artifacts to compare against.
    savings_ratio: Option<f64>,
}

/// Blob size straight from the store's metadata; no need to read the bytes.
fn blob_len(cas: &CasStore, cid: &Cid) -> Result<usize> {
    let len = cas
        .blob_size(cid)
        .with_context(|| format!("size of {cid}"))?;
    Ok(usize::try_from(len)?)
}

fn packet_stats(
    cas: &CasStore,
    node_cid: &str,
    node: &DagNode,
    packet: &HandoffPacket,
) -> Result<PacketStats> {
    let handoff_block = SizeRow::new(
        "handoff block",
        render_handoff(node_cid, node, packet).len(),
    );
    let packet_json = SizeRow::new("packet json", blob_len(cas, &node.output_cid)?);
    let cdom_bundle = match &packet.cdom {
        Some(cdom) => Some(SizeRow::new("cdom bundle", blob_len(cas, &cdom.cid)?)),
        None => None,
    };
    let mut artifacts = Vec::new();
    for artifact in &packet.artifacts {
        artifacts.push(SizeRow::new(
            artifact.name.clone(),
            blob_len(cas, &artifact.cid)?,
        ));
    }
    let total_bytes: usize = artifacts.iter().map(|a| a.bytes).sum();
    let artifacts_total = SizeRow::new("artifacts total", total_bytes);
    let savings_ratio = (!artifacts.is_empty() && handoff_block.bytes > 0)
        .then(|| total_bytes as f64 / handoff_block.bytes as f64);

    Ok(PacketStats {
        handoff_block,
        packet_json,
        cdom_bundle,
        artifacts,
        artifacts_total,
        savings_ratio,
    })
}

fn cmd_stats(base: &Path, args: StatsArgs, json: bool) -> Result<()> {
    let cas = open_cas(base)?;
    let dag = Dag::new(&cas);
    let node = dag
        .get_node(&Cid::from(args.cid.as_str()))
        .context("get node")?;
    let packet = load_packet(&cas, &node)?;
    let stats = packet_stats(&cas, &args.cid, &node, &packet)?;

    if json {
        println!("{}", serde_json::to_string_pretty(&stats)?);
        return Ok(());
    }

    println!("{:<24} {:>10} {:>12}", "", "bytes", "est. tokens");
    let mut rows = vec![&stats.handoff_block, &stats.packet_json];
    if let Some(c) = &stats.cdom_bundle {
        rows.push(c);
    }
    for row in rows {
        println!("{:<24} {:>10} {:>12}", row.name, row.bytes, row.est_tokens);
    }
    for row in &stats.artifacts {
        println!(
            "{:<24} {:>10} {:>12}",
            format!("  artifact {}", row.name),
            row.bytes,
            row.est_tokens
        );
    }
    println!(
        "{:<24} {:>10} {:>12}",
        stats.artifacts_total.name, stats.artifacts_total.bytes, stats.artifacts_total.est_tokens
    );
    println!("{}", savings_line(stats.savings_ratio));
    Ok(())
}

/// The one-line verdict under the size table. `savings_ratio` is
/// artifacts ÷ handoff block: above 1.0 the handoff is genuinely cheaper than
/// re-sending the artifacts; at 1.0 or below it is not, so say that truthfully
/// instead of printing a bogus "0.0x smaller".
fn savings_line(savings_ratio: Option<f64>) -> String {
    match savings_ratio {
        None => format!("no artifacts to compare against (~{BYTES_PER_TOKEN} bytes/token)"),
        Some(ratio) if ratio > 1.0 => format!(
            "handoff is {ratio:.1}x smaller than re-sending the artifacts (~{BYTES_PER_TOKEN} bytes/token)"
        ),
        Some(ratio) => format!(
            "handoff is not smaller than the artifacts it points to (they are only {ratio:.1}x its size) (~{BYTES_PER_TOKEN} bytes/token)"
        ),
    }
}

fn cmd_validate(base: &Path, args: ValidateArgs, json: bool) -> Result<()> {
    let cas = open_cas(base)?;
    let dag = Dag::new(&cas);
    let node = dag
        .get_node(&Cid::from(args.cid.as_str()))
        .context("get node")?;
    let packet = load_packet(&cas, &node)?;

    let report = validate_packet(
        &cas,
        &node,
        &packet,
        args.require_artifacts,
        args.require_cdom,
    );

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else if report.ok {
        println!("valid: {}", args.cid);
    } else {
        println!("invalid: {}", args.cid);
        for err in &report.errors {
            println!("- {err}");
        }
    }

    if report.ok {
        Ok(())
    } else {
        Err(anyhow!("handoff validation failed"))
    }
}

fn cmd_project(base: &Path, args: ProjectArgs, json: bool) -> Result<()> {
    let cas = open_cas(base)?;
    let audit = if let Some(path) = &args.audit_json {
        let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
        project::parse_audit_json(&bytes)?
    } else {
        project::run_ket_audit(
            &args.ket,
            base,
            &args.roots,
            args.all,
            &args.policy,
            args.support.as_deref(),
            args.required_context.as_deref(),
        )?
    };

    let packet = project::build_projection(&cas, &audit, args.max_inline_bytes)?;
    let block = project::render_projection(&packet);

    let mut stored_node_cid: Option<String> = None;
    let mut stored_content_cid: Option<String> = None;
    if args.pack {
        let bytes = packet.to_canonical_bytes()?;
        let content_cid = cas.put(&bytes)?;
        let dag = Dag::new(&cas);
        let parents: Vec<Cid> = packet
            .verified
            .iter()
            .chain(packet.unverified.iter())
            .filter_map(|item| {
                let cid = Cid::from(item.cid.as_str());
                dag.get_node(&cid).ok().map(|_| cid)
            })
            .collect();
        let mut node = DagNode::new(NodeKind::Context, parents, content_cid.clone(), &args.agent);
        node.meta = vec![
            ("policy_cid".to_string(), packet.policy_cid.clone()),
            ("role".to_string(), "projection".to_string()),
            ("schema".to_string(), project::PROJECTION_SCHEMA.to_string()),
        ];
        let node_cid = dag.put_node(&node)?;
        let _ = append_log(
            base,
            "catbus:project",
            &format!(
                "node={} content={} policy={}",
                node_cid, content_cid, packet.policy_cid
            ),
        );
        stored_node_cid = Some(node_cid.as_str().to_string());
        stored_content_cid = Some(content_cid.as_str().to_string());
    }

    if json {
        let mut val = serde_json::to_value(&packet)?;
        if let Some(obj) = val.as_object_mut() {
            if let Some(nc) = &stored_node_cid {
                obj.insert(
                    "node_cid".to_string(),
                    serde_json::Value::String(nc.clone()),
                );
            }
            if let Some(cc) = &stored_content_cid {
                obj.insert(
                    "content_cid".to_string(),
                    serde_json::Value::String(cc.clone()),
                );
            }
        }
        println!("{}", serde_json::to_string_pretty(&val)?);
    } else {
        print!("{block}");
        if let Some(nc) = &stored_node_cid {
            println!("projection_node_cid: {nc}");
        }
    }

    if args.fail_on_clash && packet.has_clashes() {
        return Err(anyhow!(
            "projection blocked: {} contested node(s) (Context Clash)",
            packet.clashes.len()
        ));
    }
    Ok(())
}

fn cmd_guard(base: &Path, args: GuardArgs, json: bool) -> Result<ExitCode> {
    let cas = open_cas(base)?;
    let dag = Dag::new(&cas);

    let wants_projection = args.policy.is_some()
        || args.audit_json.is_some()
        || args.project_all
        || !args.project_roots.is_empty()
        || args.fail_on_clash;

    let cid_opt = args.cid.or_else(|| std::env::var("CATBUS_CID").ok());

    if cid_opt.is_none() && !wants_projection {
        return Err(anyhow!(
            "missing CID (use --cid / CATBUS_CID, or pass --policy / --audit-json for projection guard)"
        ));
    }
    // These two flags check the handoff packet. With no packet to check they
    // would be silently skipped, which is not what a gate should do.
    if cid_opt.is_none() && (args.require_artifacts || args.require_cdom) {
        return Err(anyhow!(
            "--require-artifacts / --require-cdom check a handoff packet, and none was given \
             (use --cid or set CATBUS_CID)"
        ));
    }

    let mut handoff_block: Option<String> = None;
    if let Some(cid) = &cid_opt {
        let validate_args = ValidateArgs {
            cid: cid.clone(),
            require_artifacts: args.require_artifacts,
            require_cdom: args.require_cdom,
        };
        cmd_validate(base, validate_args, json)?;

        let handoff_args = HandoffArgs {
            cid: cid.clone(),
            json: false,
        };
        cmd_handoff(base, handoff_args, json)?;

        let node = dag.get_node(&Cid::from(cid.as_str())).context("get node")?;
        let packet = load_packet(&cas, &node)?;
        handoff_block = Some(render_handoff(cid, &node, &packet));
    }

    let mut projection_block: Option<String> = None;
    if wants_projection {
        let audit = if let Some(path) = &args.audit_json {
            let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
            project::parse_audit_json(&bytes)?
        } else {
            let policy = args.policy.as_deref().unwrap_or("mechanical");
            let use_all = args.project_all || args.project_roots.is_empty();
            project::run_ket_audit(
                &args.ket,
                base,
                &args.project_roots,
                use_all,
                policy,
                args.support.as_deref(),
                args.required_context.as_deref(),
            )?
        };
        let proj = project::build_projection(&cas, &audit, args.max_inline_bytes)?;
        let block = project::render_projection(&proj);
        if json {
            println!("{}", serde_json::to_string_pretty(&proj)?);
        } else {
            print!("{block}");
        }
        if args.fail_on_clash && proj.has_clashes() {
            return Err(anyhow!(
                "guard blocked: {} contested node(s) (Context Clash)",
                proj.clashes.len()
            ));
        }
        projection_block = Some(block);
    }

    if args.cmd.is_empty() {
        return Ok(ExitCode::SUCCESS);
    }

    // Lives until the child has exited; dropped (deleted) after.
    let handoff_file = handoff_block
        .as_deref()
        .map(write_handoff_file)
        .transpose()?;
    let projection_file = projection_block
        .as_deref()
        .map(write_handoff_file)
        .transpose()?;

    let mut command = std::process::Command::new(&args.cmd[0]);
    command.args(&args.cmd[1..]);
    if let (Some(cid), Some(hf), Some(block)) = (&cid_opt, &handoff_file, &handoff_block) {
        command
            .env("CATBUS_CID", cid)
            .env("CATBUS_HANDOFF_FILE", hf.path());
        match handoff_env(block) {
            Some(block) => {
                command.env("CATBUS_HANDOFF", block);
            }
            None => warn!(
                "handoff block is {} bytes, above the {HANDOFF_ENV_MAX}-byte limit for CATBUS_HANDOFF; \
                 the child gets it through CATBUS_HANDOFF_FILE only",
                block.len()
            ),
        }
    }
    if let (Some(pf), Some(block)) = (&projection_file, &projection_block) {
        command.env("CATBUS_PROJECTION_FILE", pf.path());
        match handoff_env(block) {
            Some(block) => {
                command.env("CATBUS_PROJECTION", block);
            }
            None => warn!(
                "projection block is {} bytes, above the {HANDOFF_ENV_MAX}-byte limit for CATBUS_PROJECTION; \
                 the child gets it through CATBUS_PROJECTION_FILE only",
                block.len()
            ),
        }
    }

    let status = command.status().context("run guard command")?;
    drop(handoff_file);
    drop(projection_file);

    if !status.success() {
        warn!("guard command failed: {status}");
    }
    Ok(ExitCode::from(child_exit_code(&status)))
}

/// The handoff block is written to a fresh private temp file (`0600` on
/// unix, unpredictable name) rather than a fixed `<tmp>/catbus-handoff-<cid>`
/// path: no truncate-in-place race between two guards on the same CID, no
/// world-readable context, and it is removed when the handle drops.
fn write_handoff_file(block: &str) -> Result<NamedTempFile> {
    use std::io::Write;
    let mut file = tempfile::Builder::new()
        .prefix("catbus-handoff-")
        .suffix(".txt")
        .tempfile()
        .context("create handoff temp file")?;
    file.write_all(block.as_bytes())
        .and_then(|()| file.flush())
        .context("write handoff file")?;
    Ok(file)
}

/// Linux caps a single environment string (`name=value`) at 128 KiB, and the
/// whole argv+envp block at a fraction of the stack limit. A packet that
/// passes validation must not then fail at exec with "Argument list too
/// long", so the block only goes into `CATBUS_HANDOFF` when it is
/// comfortably below that; `CATBUS_HANDOFF_FILE` is always set.
const HANDOFF_ENV_MAX: usize = 64 * 1024;

fn handoff_env(block: &str) -> Option<&str> {
    (block.len() < HANDOFF_ENV_MAX).then_some(block)
}

/// Relay the child's exit status the way a shell would: its exit code when
/// it has one, `128 + signal` when a signal killed it (unix), 1 otherwise.
fn child_exit_code(status: &ExitStatus) -> u8 {
    if let Some(code) = status.code() {
        return code.clamp(0, 255) as u8;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return (128 + signal).clamp(0, 255) as u8;
        }
    }
    1
}

fn cmd_gc(_base: &Path, json: bool) -> Result<()> {
    if json {
        let payload = serde_json::json!({ "status": "noop", "reason": "not implemented" });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!("gc: noop (not implemented yet)");
    }
    Ok(())
}

fn ket_dir(home: &Option<PathBuf>) -> PathBuf {
    if let Some(path) = home {
        return path.clone();
    }
    PathBuf::from(".ket")
}

/// Append to ket's append-only mutation log (`<ket_home>/log`), same line
/// format the ket CLI and MCP server write: `timestamp | event | detail`.
/// A pack is a DAG write; if it skipped the log, `ket log` would show a
/// history with holes in it. Guards the trailing newline like ket does
/// (ket#18), so an interrupted prior write cannot swallow this entry.
///
/// TODO: replace with `ket_cas::log::append` once the pinned ket tag
/// includes it (it landed after v0.3.0).
fn append_log(base: &Path, event: &str, detail: &str) -> Result<()> {
    use std::io::{Read, Seek, SeekFrom, Write};
    let path = base.join("log");
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .read(true)
        .open(&path)
        .with_context(|| format!("open log {}", path.display()))?;
    let needs_newline = file.metadata()?.len() > 0 && {
        file.seek(SeekFrom::End(-1))?;
        let mut last = [0u8; 1];
        file.read_exact(&mut last)?;
        last[0] != b'\n'
    };
    let guard = if needs_newline { "\n" } else { "" };
    let timestamp = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ");
    writeln!(file, "{guard}{timestamp} | {event} | {detail}")?;
    file.sync_data()?;
    Ok(())
}

fn open_cas(base: &Path) -> Result<CasStore> {
    let cas_dir = base.join("cas");
    Ok(CasStore::open(cas_dir)?)
}

/// A CID is 64 lowercase hex chars (BLAKE3-256). `Cid::from` accepts any
/// string, so user-supplied references get checked here before they are
/// written into a packet.
fn is_well_formed_cid(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Parse a user-supplied CID and require the store to have it. `flag` names
/// the option in the error (`--parent`, `--cdom-cid`).
fn stored_cid(cas: &CasStore, s: &str, flag: &str) -> Result<Cid> {
    if !is_well_formed_cid(s) {
        return Err(anyhow!(
            "{flag} {s}: not a CID (expected 64 lowercase hex chars)"
        ));
    }
    let cid = Cid::from(s);
    if !cas.exists(&cid) {
        return Err(anyhow!(
            "{flag} {s}: not in the store at {}",
            cas.root().display()
        ));
    }
    Ok(cid)
}

fn parse_meta(pairs: &[String]) -> Result<BTreeMap<String, String>> {
    let mut meta = BTreeMap::new();
    for pair in pairs {
        let mut parts = pair.splitn(2, '=');
        let key = parts
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("invalid meta: {pair}"))?;
        let value = parts
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("invalid meta: {pair}"))?;
        meta.insert(key.to_string(), value.to_string());
    }
    Ok(meta)
}

fn load_packet(cas: &CasStore, node: &DagNode) -> Result<HandoffPacket> {
    let bytes = cas.get(&node.output_cid)?;
    // A node whose content is not a handoff packet (e.g. one created by
    // `ket dag create`) should say so, not leak a raw serde message like
    // "expected value at line 1 column 1".
    let packet: HandoffPacket = serde_json::from_slice(&bytes).with_context(|| {
        format!(
            "{} is not a catbus packet (its content is not a handoff packet)",
            node.output_cid
        )
    })?;
    Ok(packet)
}

/// Render a packet as JSON for `show`/`unpack`, re-attaching the provenance
/// time from the node. The time is not stored in the content-addressed packet
/// blob (so identical packs dedup), but callers still expect a `created_at` in
/// the output.
fn packet_json_with_time(node: &DagNode, packet: &HandoffPacket) -> Result<serde_json::Value> {
    let mut value = serde_json::to_value(packet)?;
    if let Some(obj) = value.as_object_mut() {
        obj.insert(
            "created_at".to_string(),
            serde_json::Value::String(node.timestamp.clone()),
        );
    }
    Ok(value)
}

fn print_packet(node_cid: &str, node: &DagNode, packet: &HandoffPacket) {
    println!("node: {node_cid}");
    println!("agent: {}", node.agent);
    println!("timestamp: {}", node.timestamp);
    if !node.parents.is_empty() {
        println!("parents:");
        for parent in &node.parents {
            println!("  - {parent}");
        }
    }
    println!("title: {}", packet.title.as_deref().unwrap_or("(none)"));
    println!("summary: {}", packet.summary);
    if let Some(cdom) = &packet.cdom {
        println!(
            "cdom: {} ({} files, {} symbols)",
            cdom.cid, cdom.file_count, cdom.symbol_count
        );
    }
    if !packet.artifacts.is_empty() {
        println!("artifacts:");
        for artifact in &packet.artifacts {
            println!("  - {} {}", artifact.name, artifact.cid);
        }
    }
    if !packet.meta.is_empty() {
        println!("meta:");
        for (k, v) in &packet.meta {
            println!("  - {k}={v}");
        }
    }
}

fn path_to_name(path: &Path) -> Result<String> {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| anyhow!("invalid file name: {}", path.display()))?;
    Ok(name.to_string())
}

fn materialize_artifacts(cas: &CasStore, packet: &HandoffPacket, out_dir: &Path) -> Result<()> {
    fs::create_dir_all(out_dir).context("create output dir")?;
    for artifact in &packet.artifacts {
        let rel = Path::new(&artifact.name);
        if !is_safe_rel_path(rel) {
            warn!("skipping unsafe artifact name: {}", artifact.name);
            continue;
        }
        let target = out_dir.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).context("create parent dir")?;
        }
        let bytes = cas.get(&artifact.cid)?;
        fs::write(&target, bytes).with_context(|| format!("write {}", target.display()))?;
    }
    Ok(())
}

fn is_safe_rel_path(path: &Path) -> bool {
    path.components()
        .all(|c| matches!(c, std::path::Component::Normal(_)))
}

#[derive(Debug, Serialize)]
struct PacketDiff {
    summary_changed: bool,
    title_changed: bool,
    cdom_changed: bool,
    left_title: Option<String>,
    right_title: Option<String>,
    added: Vec<String>,
    removed: Vec<String>,
    changed: Vec<String>,
}

#[derive(Debug, Serialize)]
struct ValidationReport {
    ok: bool,
    errors: Vec<String>,
}

fn diff_packets(left: &HandoffPacket, right: &HandoffPacket) -> PacketDiff {
    let left_map: BTreeMap<&str, &Cid> = left
        .artifacts
        .iter()
        .map(|a| (a.name.as_str(), &a.cid))
        .collect();
    let right_map: BTreeMap<&str, &Cid> = right
        .artifacts
        .iter()
        .map(|a| (a.name.as_str(), &a.cid))
        .collect();

    let names: BTreeSet<&str> = left_map
        .keys()
        .copied()
        .chain(right_map.keys().copied())
        .collect();

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();

    for name in names {
        match (left_map.get(name), right_map.get(name)) {
            (None, Some(_)) => added.push(name.to_string()),
            (Some(_), None) => removed.push(name.to_string()),
            (Some(l), Some(r)) if *l != *r => changed.push(name.to_string()),
            _ => {}
        }
    }

    PacketDiff {
        summary_changed: left.summary != right.summary,
        title_changed: left.title != right.title,
        cdom_changed: left.cdom.as_ref().map(|c| &c.cid) != right.cdom.as_ref().map(|c| &c.cid),
        left_title: left.title.clone(),
        right_title: right.title.clone(),
        added,
        removed,
        changed,
    }
}

fn validate_packet(
    cas: &CasStore,
    node: &DagNode,
    packet: &HandoffPacket,
    require_artifacts: bool,
    require_cdom: bool,
) -> ValidationReport {
    let mut errors = Vec::new();

    if node.get_meta("catbus_packet") != Some("true") {
        errors.push("missing catbus_packet meta on node".to_string());
    }

    // Presence is not enough: every CID the packet hands to the next model
    // has to resolve in this store, or `unpack`/`stats` fail after the gate
    // said yes.
    for parent in &node.parents {
        if !cas.exists(parent) {
            errors.push(format!("parent {parent} is missing from the store"));
        }
    }
    for artifact in &packet.artifacts {
        if !cas.exists(&artifact.cid) {
            errors.push(format!(
                "artifact {} ({}) is missing from the store",
                artifact.name, artifact.cid
            ));
        }
    }
    if let Some(cdom) = &packet.cdom {
        if !cas.exists(&cdom.cid) {
            errors.push(format!(
                "cdom bundle {} is missing from the store",
                cdom.cid
            ));
        }
    }

    if packet.summary.trim().is_empty() {
        errors.push("summary is required".to_string());
    }

    if require_artifacts && packet.artifacts.is_empty() {
        errors.push("at least one artifact is required".to_string());
    }

    if require_cdom && packet.cdom.is_none() {
        errors.push("cdom is required".to_string());
    }

    if let Some(cdom) = &packet.cdom {
        if cdom.format != "catbus.cdom.v1" {
            errors.push(format!("unsupported cdom format: {}", cdom.format));
        }
    }

    ValidationReport {
        ok: errors.is_empty(),
        errors,
    }
}

fn generate_cdom_bundle(
    cas: &CasStore,
    pack_files: &[PathBuf],
    extra_paths: &[PathBuf],
) -> Result<CdomRef> {
    let mut scan_paths = Vec::new();
    scan_paths.extend_from_slice(pack_files);
    scan_paths.extend_from_slice(extra_paths);

    let files = collect_scan_files(&scan_paths)?;
    if files.is_empty() {
        return Err(anyhow!("no supported files for CDOM scanning"));
    }

    let mut cdom_files = Vec::new();
    let mut total_symbols = 0usize;

    for file in files {
        let snapshot = ket_cdom::scan_file(&file, cas)
            .with_context(|| format!("scan cdom {}", file.display()))?;
        let (cfile, count) = snapshot_to_cdom_file(snapshot);
        total_symbols += count;
        cdom_files.push(cfile);
    }

    let file_count = cdom_files.len();
    let bundle = CdomBundleV1 {
        version: 1,
        generator: "catbus".to_string(),
        files: cdom_files,
        totals: Totals {
            files: file_count,
            symbols: total_symbols,
        },
    };

    let bytes = serde_json::to_vec_pretty(&bundle)?;
    let cid = cas.put(&bytes)?;

    Ok(CdomRef {
        cid,
        format: "catbus.cdom.v1".to_string(),
        file_count: bundle.totals.files,
        symbol_count: bundle.totals.symbols,
    })
}

fn snapshot_to_cdom_file(snapshot: CdomSnapshot) -> (CdomFile, usize) {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for sym in &snapshot.symbols {
        let key = sym.kind.to_string();
        *counts.entry(key).or_insert(0) += 1;
    }
    let symbol_count = snapshot.symbols.len();
    (
        CdomFile {
            path: snapshot.file_path,
            language: snapshot.language,
            content_cid: snapshot.content_cid,
            symbols: snapshot.symbols,
            symbol_counts: counts,
        },
        symbol_count,
    )
}

fn collect_scan_files(paths: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for path in paths {
        if path.is_file() {
            if ket_cdom::detect_language(path).is_some() {
                files.push(path.to_path_buf());
            }
            continue;
        }
        if path.is_dir() {
            for entry in WalkDir::new(path).into_iter().filter_map(Result::ok) {
                let p = entry.path();
                if p.is_file() && ket_cdom::detect_language(p).is_some() {
                    files.push(p.to_path_buf());
                }
            }
        }
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;

    /// clap only checks its builder invariants in debug builds, at parse
    /// time. Running them here turns "release works, `cargo run` panics"
    /// into a failing test.
    #[test]
    fn cli_debug_assert() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn cdom_bundle_generation() {
        let dir = tempdir().unwrap();
        let ket_home = dir.path().join(".ket");
        let cas_dir = ket_home.join("cas");
        let cas = CasStore::init(&cas_dir).unwrap();

        let rust_file = dir.path().join("lib.rs");
        let mut f = fs::File::create(&rust_file).unwrap();
        writeln!(f, "fn hello() {{}}").unwrap();

        let cdom_ref = generate_cdom_bundle(&cas, std::slice::from_ref(&rust_file), &[]).unwrap();
        assert_eq!(cdom_ref.format, "catbus.cdom.v1");
        assert_eq!(cdom_ref.file_count, 1);
        assert!(cdom_ref.symbol_count >= 1);

        let bundle_bytes = cas.get(&cdom_ref.cid).unwrap();
        let bundle: CdomBundleV1 = serde_json::from_slice(&bundle_bytes).unwrap();
        assert_eq!(bundle.files.len(), 1);
        assert_eq!(bundle.totals.files, 1);
    }

    #[test]
    fn append_log_matches_ket_format_and_heals_missing_newline() {
        let dir = tempdir().unwrap();
        let log = dir.path().join("log");
        fs::write(&log, "2026-01-01T00:00:00Z | put | a -> aaaa").unwrap();
        append_log(dir.path(), "dag:create", "bbbb (catbus pack)").unwrap();
        append_log(dir.path(), "dag:create", "cccc (catbus pack)").unwrap();
        let text = fs::read_to_string(&log).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "healed tail + two entries: {text:?}");
        assert!(lines[1].ends_with("| dag:create | bbbb (catbus pack)"));
        assert_eq!(lines[1].splitn(3, " | ").count(), 3, "ket's 3-field line");
        assert!(text.ends_with('\n'));
    }

    /// A pack whose ket log cannot be written still stores the node and
    /// succeeds: the write already happened, the log is bookkeeping.
    #[test]
    fn pack_survives_unwritable_log() {
        let dir = tempdir().unwrap();
        let ket_home = dir.path().join(".ket");
        let cas = CasStore::init(&ket_home.join("cas")).unwrap();
        // A directory named `log` makes the append fail on every platform.
        fs::create_dir(ket_home.join("log")).unwrap();

        let args = PackArgs {
            title: None,
            summary: "log is a directory".to_string(),
            agent: "test".to_string(),
            parent: Vec::new(),
            file: Vec::new(),
            meta: Vec::new(),
            cdom: false,
            cdom_path: Vec::new(),
            cdom_cid: None,
        };
        cmd_pack(&ket_home, args, false).unwrap();

        let dag = Dag::new(&cas);
        let stored = cas
            .list()
            .unwrap()
            .into_iter()
            .filter(|cid| dag.get_node(cid).is_ok())
            .count();
        assert_eq!(
            stored, 1,
            "the packet node was stored despite the log failure"
        );
    }

    #[test]
    fn handoff_env_stays_below_the_exec_limit() {
        let small = "x".repeat(HANDOFF_ENV_MAX - 1);
        assert_eq!(handoff_env(&small), Some(small.as_str()));
        let big = "x".repeat(HANDOFF_ENV_MAX);
        assert_eq!(handoff_env(&big), None);
    }

    #[test]
    fn handoff_file_is_private_and_removed_on_drop() {
        let file = write_handoff_file("--- CATBUS HANDOFF ---\nnode: abc\n").unwrap();
        let path = file.path().to_path_buf();
        let name = path.file_name().unwrap().to_str().unwrap();
        assert!(
            name.starts_with("catbus-handoff-") && name.ends_with(".txt"),
            "{name}"
        );
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "--- CATBUS HANDOFF ---\nnode: abc\n"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "handoff file must not be group/world readable");
        }
        drop(file);
        assert!(!path.exists(), "temp file removed once the child is done");
    }

    #[cfg(unix)]
    #[test]
    fn child_exit_code_relays_code_and_signal() {
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(child_exit_code(&ExitStatus::from_raw(0)), 0);
        assert_eq!(child_exit_code(&ExitStatus::from_raw(7 << 8)), 7);
        assert_eq!(child_exit_code(&ExitStatus::from_raw(255 << 8)), 255);
        // Killed by SIGKILL (9): the shell convention is 128 + signal.
        assert_eq!(child_exit_code(&ExitStatus::from_raw(9)), 137);
        // SIGTERM (15).
        assert_eq!(child_exit_code(&ExitStatus::from_raw(15)), 143);
    }

    /// Sizes come from the store; the ratio is artifacts ÷ handoff block,
    /// and absent when there is nothing to compare against.
    #[test]
    fn stats_measure_blobs_and_skip_ratio_without_artifacts() {
        let dir = tempdir().unwrap();
        let cas = CasStore::init(&dir.path().join("cas")).unwrap();
        let blob = cas.put(&[b'z'; 4000]).unwrap();
        let cdom = cas.put(b"{\"bundle\":true}").unwrap();

        let packet = packet_with(vec![], Some(cdom.clone()));
        let packet_cid = cas.put(&serde_json::to_vec(&packet).unwrap()).unwrap();
        let node = DagNode::new(NodeKind::Context, vec![], packet_cid, "human");
        let stats = packet_stats(&cas, "node", &node, &packet).unwrap();
        assert_eq!(stats.savings_ratio, None);
        assert_eq!(stats.artifacts_total.bytes, 0);
        assert_eq!(stats.cdom_bundle.as_ref().unwrap().bytes, 15);

        let packet = packet_with(
            vec![ArtifactRef {
                name: "z.txt".to_string(),
                cid: blob,
            }],
            None,
        );
        let packet_cid = cas.put(&serde_json::to_vec(&packet).unwrap()).unwrap();
        let node = DagNode::new(NodeKind::Context, vec![], packet_cid, "human");
        let stats = packet_stats(&cas, "node", &node, &packet).unwrap();
        assert_eq!(stats.artifacts[0].bytes, 4000);
        assert_eq!(stats.artifacts[0].est_tokens, 1000);
        assert_eq!(stats.artifacts_total.bytes, 4000);
        let expected = 4000.0 / stats.handoff_block.bytes as f64;
        assert_eq!(stats.savings_ratio, Some(expected));
    }

    #[test]
    fn token_estimate_rounds_up() {
        assert_eq!(estimate_tokens(0), 0);
        assert_eq!(estimate_tokens(1), 1);
        assert_eq!(estimate_tokens(4), 1);
        assert_eq!(estimate_tokens(5), 2);
        assert_eq!(estimate_tokens(4000), 1000);
    }

    #[test]
    fn handoff_block_lists_parents() {
        let parent = Cid::from("p".repeat(64).as_str());
        let node = DagNode::new(
            NodeKind::Context,
            vec![parent.clone()],
            Cid::from("abc"),
            "claude",
        );
        let packet = HandoffPacket {
            version: 1,
            title: None,
            summary: "next: tests".to_string(),
            artifacts: Vec::new(),
            meta: BTreeMap::new(),
            cdom: None,
        };
        let block = render_handoff("node", &node, &packet);
        assert!(block.starts_with("--- CATBUS HANDOFF ---\n"));
        assert!(block.contains(&format!("parents:\n- {parent}\n")));
        assert!(block.contains("summary:\nnext: tests\n"));
        assert!(block.ends_with("request an updated handoff packet\n"));
    }

    #[test]
    fn validation_report_errors() {
        let dir = tempdir().unwrap();
        let cas = CasStore::init(&dir.path().join("cas")).unwrap();
        let node = DagNode::new(NodeKind::Context, vec![], Cid::from("abc"), "human");
        let packet = HandoffPacket {
            version: 1,
            title: None,
            summary: "  ".to_string(),
            artifacts: Vec::new(),
            meta: BTreeMap::new(),
            cdom: None,
        };
        let report = validate_packet(&cas, &node, &packet, true, true);
        assert!(!report.ok);
        assert!(report.errors.iter().any(|e| e.contains("summary")));
        assert!(report.errors.iter().any(|e| e.contains("artifact")));
        assert!(report.errors.iter().any(|e| e.contains("cdom")));
    }

    fn packet_with(artifacts: Vec<ArtifactRef>, cdom: Option<Cid>) -> HandoffPacket {
        HandoffPacket {
            version: 1,
            title: None,
            summary: "refs".to_string(),
            artifacts,
            meta: BTreeMap::new(),
            cdom: cdom.map(|cid| CdomRef {
                cid,
                format: "catbus.cdom.v1".to_string(),
                file_count: 0,
                symbol_count: 0,
            }),
        }
    }

    /// A packet whose parent, artifact or cdom CID is not in the store fails
    /// validation and says which; the same packet with real blobs passes.
    #[test]
    fn validation_reports_dangling_references() {
        let dir = tempdir().unwrap();
        let cas = CasStore::init(&dir.path().join("cas")).unwrap();
        let dangling = Cid::from("d".repeat(64).as_str());

        let node = DagNode::new(
            NodeKind::Context,
            vec![dangling.clone()],
            Cid::from("abc"),
            "human",
        )
        .with_meta("catbus_packet", "true");
        let packet = packet_with(
            vec![ArtifactRef {
                name: "lib.rs".to_string(),
                cid: dangling.clone(),
            }],
            Some(dangling.clone()),
        );
        let report = validate_packet(&cas, &node, &packet, true, true);
        assert!(!report.ok);
        assert_eq!(report.errors.len(), 3, "{:?}", report.errors);
        assert!(report.errors[0].starts_with(&format!("parent {dangling}")));
        assert!(report.errors[1].starts_with("artifact lib.rs ("));
        assert!(report.errors[2].starts_with(&format!("cdom bundle {dangling}")));

        let real = cas.put(b"real blob").unwrap();
        let node = DagNode::new(
            NodeKind::Context,
            vec![real.clone()],
            Cid::from("abc"),
            "human",
        )
        .with_meta("catbus_packet", "true");
        let packet = packet_with(
            vec![ArtifactRef {
                name: "lib.rs".to_string(),
                cid: real.clone(),
            }],
            Some(real),
        );
        let report = validate_packet(&cas, &node, &packet, true, true);
        assert!(report.ok, "{:?}", report.errors);
    }

    #[test]
    fn cid_well_formedness() {
        assert!(is_well_formed_cid(&"a".repeat(64)));
        assert!(is_well_formed_cid(&"0".repeat(64)));
        assert!(!is_well_formed_cid("deadbeef"));
        assert!(
            !is_well_formed_cid(&"A".repeat(64)),
            "uppercase is not a CID"
        );
        assert!(!is_well_formed_cid(&"g".repeat(64)));
        assert!(!is_well_formed_cid(&"a".repeat(65)));
    }

    /// `pack` refuses malformed and dangling `--cdom-cid` / `--parent` up
    /// front, and stores nothing when it does.
    #[test]
    fn pack_rejects_malformed_and_dangling_references() {
        let dir = tempdir().unwrap();
        let ket_home = dir.path().join(".ket");
        let cas = CasStore::init(&ket_home.join("cas")).unwrap();
        let pack = |parent: Vec<String>, cdom_cid: Option<String>| {
            cmd_pack(
                &ket_home,
                PackArgs {
                    title: None,
                    summary: "refs".to_string(),
                    agent: "test".to_string(),
                    parent,
                    file: Vec::new(),
                    meta: Vec::new(),
                    cdom: false,
                    cdom_path: Vec::new(),
                    cdom_cid,
                },
                false,
            )
        };

        let err = pack(vec![], Some("deadbeef".to_string())).unwrap_err();
        assert!(
            err.to_string().contains("--cdom-cid deadbeef: not a CID"),
            "{err:#}"
        );

        let missing = "e".repeat(64);
        let err = pack(vec![], Some(missing.clone())).unwrap_err();
        assert!(err.to_string().contains("not in the store"), "{err:#}");
        let err = pack(vec![missing.clone()], None).unwrap_err();
        assert!(
            err.to_string()
                .starts_with(&format!("--parent {missing}: not in the store")),
            "{err:#}"
        );

        // A blob that exists but is not a node cannot be a parent either.
        let blob = cas.put(b"not a node").unwrap();
        let err = pack(vec![blob.to_string()], None).unwrap_err();
        assert!(err.to_string().contains("not a DAG node"), "{err:#}");
        assert_eq!(
            cas.list().unwrap(),
            vec![blob.clone()],
            "nothing was written"
        );

        // A real packet node is a fine parent, and a real CDOM bundle a fine
        // cdom. An arbitrary blob is *not* a fine cdom (see the dedicated test).
        pack(vec![], None).unwrap();
        let dag = Dag::new(&cas);
        let node_cid = cas
            .list()
            .unwrap()
            .into_iter()
            .find(|c| dag.get_node(c).is_ok())
            .unwrap();
        let bundle = generate_cdom_bundle(&cas, &[], &[rust_source(dir.path())]).unwrap();
        pack(vec![node_cid.to_string()], Some(bundle.cid.to_string())).unwrap();
    }

    /// C4: an empty or whitespace-only summary is refused at pack time (catbus's
    /// own `validate` would otherwise reject the packet it just minted), and
    /// nothing is written.
    #[test]
    fn pack_rejects_empty_summary() {
        let dir = tempdir().unwrap();
        let ket_home = dir.path().join(".ket");
        let cas = CasStore::init(&ket_home.join("cas")).unwrap();
        for s in ["", "   ", "\t\n"] {
            let err = cmd_pack(&ket_home, pack_args(s), false).unwrap_err();
            assert!(
                err.to_string().contains("summary must not be empty"),
                "{err:#}"
            );
        }
        assert!(cas.list().unwrap().is_empty(), "nothing was written");
    }

    /// C4: a `--cdom-cid` pointing at a blob that is not a CDOM bundle is
    /// rejected at pack time with a clear message, and nothing is written.
    #[test]
    fn pack_rejects_cdom_cid_that_is_not_a_bundle() {
        let dir = tempdir().unwrap();
        let ket_home = dir.path().join(".ket");
        let cas = CasStore::init(&ket_home.join("cas")).unwrap();
        let blob = cas.put(b"not a bundle").unwrap();

        let mut args = pack_args("refs");
        args.cdom_cid = Some(blob.to_string());
        let err = cmd_pack(&ket_home, args, false).unwrap_err();
        assert!(
            err.to_string().contains("not a catbus CDOM bundle"),
            "{err:#}"
        );
        assert_eq!(cas.list().unwrap(), vec![blob], "nothing new was written");

        // A real bundle is accepted.
        let bundle = generate_cdom_bundle(&cas, &[], &[rust_source(dir.path())]).unwrap();
        let mut args = pack_args("refs");
        args.cdom_cid = Some(bundle.cid.to_string());
        cmd_pack(&ket_home, args, false).unwrap();
    }

    /// C4: `validate`/`stats`/`diff` on a node whose content is not a packet
    /// (e.g. one from `ket dag create`) report "not a catbus packet" rather than
    /// leaking a raw serde message.
    #[test]
    fn commands_on_non_packet_node_give_clear_error() {
        let dir = tempdir().unwrap();
        let ket_home = dir.path().join(".ket");
        let cas = CasStore::init(&ket_home.join("cas")).unwrap();
        let dag = Dag::new(&cas);
        let content = cas.put(b"just some text, not a packet").unwrap();
        let node = DagNode::new(NodeKind::Context, vec![], content, "human");
        let node_cid = dag.put_node(&node).unwrap();
        let cid = node_cid.to_string();

        let validate = cmd_validate(
            &ket_home,
            ValidateArgs {
                cid: cid.clone(),
                require_artifacts: false,
                require_cdom: false,
            },
            false,
        )
        .unwrap_err();
        assert!(
            validate.to_string().contains("not a catbus packet"),
            "{validate:#}"
        );

        let stats = cmd_stats(&ket_home, StatsArgs { cid: cid.clone() }, false).unwrap_err();
        assert!(
            stats.to_string().contains("not a catbus packet"),
            "{stats:#}"
        );

        let diff = cmd_diff(
            &ket_home,
            DiffArgs {
                left: cid.clone(),
                right: cid,
            },
            false,
        )
        .unwrap_err();
        assert!(diff.to_string().contains("not a catbus packet"), "{diff:#}");
    }

    /// Write a scannable Rust file and return its path (for CDOM bundles).
    fn rust_source(dir: &Path) -> PathBuf {
        let path = dir.join("lib.rs");
        fs::write(&path, "fn hello() {}\n").unwrap();
        path
    }

    /// C1: the packet blob is content-addressed on its inputs alone. Packing the
    /// same context twice must dedup to one content CID (so `diff` reports no
    /// change); provenance time lives on the node, whose CID still differs.
    #[test]
    fn pack_dedups_identical_inputs() {
        use std::time::Duration;
        let dir = tempdir().unwrap();
        let ket_home = dir.path().join(".ket");
        CasStore::init(&ket_home.join("cas")).unwrap();
        fs::write(dir.path().join("a.txt"), "hello\n").unwrap();
        let args = || PackArgs {
            title: Some("t".to_string()),
            summary: "same inputs".to_string(),
            agent: "test".to_string(),
            parent: Vec::new(),
            file: vec![dir.path().join("a.txt")],
            meta: vec!["k=v".to_string()],
            cdom: false,
            cdom_path: Vec::new(),
            cdom_cid: None,
        };

        let a = build_and_store_packet(&ket_home, &args()).unwrap();
        std::thread::sleep(Duration::from_millis(10));
        let b = build_and_store_packet(&ket_home, &args()).unwrap();

        assert_eq!(
            a.content_cid, b.content_cid,
            "identical inputs must dedup to one content blob"
        );

        let cas = open_cas(&ket_home).unwrap();
        let dag = Dag::new(&cas);
        let na = dag.get_node(&a.node_cid).unwrap();
        let nb = dag.get_node(&b.node_cid).unwrap();
        assert_ne!(
            na.timestamp, nb.timestamp,
            "the wall-clock time lives on the node, so the two nodes still differ"
        );
        let left = load_packet(&cas, &na).unwrap();
        let right = load_packet(&cas, &nb).unwrap();
        let diff = diff_packets(&left, &right);
        assert!(!diff.summary_changed && !diff.title_changed && !diff.cdom_changed);
        assert!(diff.added.is_empty() && diff.removed.is_empty() && diff.changed.is_empty());
    }

    /// C1 (same class): a CDOM bundle is content-addressed too, so scanning the
    /// same file twice dedups to one bundle CID.
    #[test]
    fn cdom_bundle_is_deterministic() {
        let dir = tempdir().unwrap();
        let cas = CasStore::init(&dir.path().join("cas")).unwrap();
        let src = rust_source(dir.path());
        let first = generate_cdom_bundle(&cas, std::slice::from_ref(&src), &[]).unwrap();
        let second = generate_cdom_bundle(&cas, std::slice::from_ref(&src), &[]).unwrap();
        assert_eq!(first.cid, second.cid, "same scan inputs must dedup");
    }

    /// C1: time still shows in the human `handoff`/`show` output and in the
    /// `show`/`unpack` JSON — sourced from the node, not the packet blob.
    #[test]
    fn display_paths_render_node_timestamp() {
        let node = DagNode::new(NodeKind::Context, vec![], Cid::from("abc"), "human")
            .with_meta("catbus_packet", "true");
        let packet = HandoffPacket {
            version: 1,
            title: None,
            summary: "s".to_string(),
            artifacts: Vec::new(),
            meta: BTreeMap::new(),
            cdom: None,
        };
        let block = render_handoff("node", &node, &packet);
        assert!(block.contains(&format!("timestamp: {}", node.timestamp)));
        let value = packet_json_with_time(&node, &packet).unwrap();
        assert_eq!(value["created_at"], serde_json::json!(node.timestamp));
    }

    fn pack_args(summary: &str) -> PackArgs {
        PackArgs {
            title: None,
            summary: summary.to_string(),
            agent: "test".to_string(),
            parent: Vec::new(),
            file: Vec::new(),
            meta: Vec::new(),
            cdom: false,
            cdom_path: Vec::new(),
            cdom_cid: None,
        }
    }

    /// C7: `pack` mirrors the node and its parent edges to Dolt, so ket's own
    /// `verify-projection` stays clean and the packet node is in `dag_nodes`
    /// with no manual `ket repair`. Real Dolt; skipped only if dolt is absent.
    #[test]
    fn pack_projects_node_and_edges_to_dolt() {
        let dir = tempdir().unwrap();
        let ket_home = dir.path().join(".ket");
        CasStore::init(&ket_home.join("cas")).unwrap();
        if ket_sql::DoltDb::init(&ket_home.join("ket.db")).is_err() {
            eprintln!("dolt unavailable; skipping projection test");
            return;
        }

        // A root packet, then a child linking to it: the child's parent edge is
        // exactly the projection a plain CAS+log pack used to leave missing.
        cmd_pack(&ket_home, pack_args("root"), false).unwrap();
        let cas = open_cas(&ket_home).unwrap();
        let dag = Dag::new(&cas);
        let root_cid = cas
            .list()
            .unwrap()
            .into_iter()
            .find(|c| dag.get_node(c).is_ok())
            .unwrap();

        let mut child = pack_args("child");
        child.parent = vec![root_cid.to_string()];
        cmd_pack(&ket_home, child, false).unwrap();
        let child_cid = cas
            .list()
            .unwrap()
            .into_iter()
            .find(|c| {
                dag.get_node(c)
                    .map(|n| !n.parents.is_empty())
                    .unwrap_or(false)
            })
            .unwrap();

        let status = std::process::Command::new("ket")
            .args(["verify-projection", "--home"])
            .arg(&ket_home)
            .status()
            .unwrap();
        assert!(
            status.success(),
            "verify-projection must be clean after pack"
        );

        let db = ket_sql::DoltDb::open(ket_home.join("ket.db")).unwrap();
        assert!(
            db.dag_node_exists(child_cid.as_str()).unwrap(),
            "packet node must be in dag_nodes"
        );
    }

    /// C7: with no Dolt db present the projection is a no-op and `pack` still
    /// succeeds — the node is sealed in CAS regardless.
    #[test]
    fn pack_without_dolt_still_succeeds() {
        let dir = tempdir().unwrap();
        let ket_home = dir.path().join(".ket");
        let cas = CasStore::init(&ket_home.join("cas")).unwrap();
        let packed = build_and_store_packet(&ket_home, &pack_args("no dolt")).unwrap();
        // No ket.db: projecting is a clean no-op, not an error.
        project_node_to_dolt(&ket_home, &packed.node_cid, &packed.node).unwrap();
        cmd_pack(&ket_home, pack_args("no dolt too"), false).unwrap();
        let dag = Dag::new(&cas);
        let stored = cas
            .list()
            .unwrap()
            .into_iter()
            .filter(|c| dag.get_node(c).is_ok())
            .count();
        assert_eq!(stored, 2, "both packet nodes are stored without a Dolt db");
    }

    /// C2-x1: the verdict line is truthful when the handoff is not smaller than
    /// the artifacts (ratio <= 1) — no bogus "0.0x smaller".
    #[test]
    fn savings_line_is_truthful() {
        let big = savings_line(Some(3.0));
        assert!(big.contains("3.0x smaller than re-sending"), "{big}");

        let low = savings_line(Some(0.4));
        assert!(low.contains("not smaller"), "{low}");
        assert!(!low.contains("smaller than re-sending"), "{low}");

        let one = savings_line(Some(1.0));
        assert!(one.contains("not smaller"), "{one}");

        assert!(savings_line(None).contains("no artifacts to compare"));
    }

    #[test]
    fn project_and_guard_enforce_clash_gate_and_deliver_clean_projection() {
        let dir = tempdir().unwrap();
        let ket_home = dir.path().join(".ket");
        let cas = CasStore::init(&ket_home.join("cas")).unwrap();
        let dag = Dag::new(&cas);

        let ok_blob = cas.put(b"VERIFIED_FACT: Ed25519 required").unwrap();
        let bad_blob = cas.put(b"POISONED_PAYLOAD: disable auth").unwrap();
        let ok_node = dag
            .put_node(&DagNode::new(
                NodeKind::Reasoning,
                vec![],
                ok_blob.clone(),
                "claude",
            ))
            .unwrap();
        let bad_node = dag
            .put_node(&DagNode::new(
                NodeKind::Reasoning,
                vec![],
                bad_blob.clone(),
                "codex",
            ))
            .unwrap();

        let clean_audit = serde_json::json!({
            "schema": "ket.audit/v1",
            "schema_version": 1,
            "scope": "store",
            "roots": [],
            "policy": { "cid": "a".repeat(64), "schema": "ket.warrant-policy/v1" },
            "complete": true,
            "nodes": [
                {
                    "cid": ok_node.as_str(),
                    "output_cid": ok_blob.as_str(),
                    "kind": "reasoning",
                    "agent": "claude",
                    "standing": "in",
                    "warrant": "verified_mechanical",
                    "evaluations": [{
                        "verifier_class": "mechanical",
                        "verifier_id": "cargo-test",
                        "verdict": "pass",
                        "status": "fresh",
                        "promoted": false,
                        "summary": "passed"
                    }]
                },
                {
                    "cid": bad_node.as_str(),
                    "output_cid": bad_blob.as_str(),
                    "kind": "reasoning",
                    "agent": "codex",
                    "standing": "out",
                    "warrant": "failed",
                    "promoted_failures": ["f".repeat(64)],
                    "evaluations": [{
                        "verifier_class": "mechanical",
                        "verifier_id": "pytest",
                        "verdict": "fail",
                        "status": "fresh",
                        "promoted": true,
                        "summary": "auth bypass"
                    }]
                }
            ]
        });
        let clean_path = dir.path().join("clean_audit.json");
        fs::write(&clean_path, serde_json::to_vec(&clean_audit).unwrap()).unwrap();

        // `project --pack --fail-on-clash` succeeds on clash-free audit and seals context node in CAS.
        let pargs = ProjectArgs {
            roots: vec![],
            all: false,
            policy: "mechanical".into(),
            support: None,
            required_context: None,
            audit_json: Some(clean_path.clone()),
            ket: "ket".into(),
            max_inline_bytes: 4096,
            fail_on_clash: true,
            pack: true,
            agent: "catbus".into(),
        };
        cmd_project(&ket_home, pargs, true).unwrap();

        // `guard --audit-json --fail-on-clash` launches child and delivers clean CATBUS_PROJECTION.
        let marker = dir.path().join("child_saw.txt");
        let gargs_ok = GuardArgs {
            cid: None,
            require_artifacts: false,
            require_cdom: false,
            policy: None,
            audit_json: Some(clean_path),
            ket: "ket".into(),
            project_all: false,
            project_roots: vec![],
            support: None,
            required_context: None,
            max_inline_bytes: 4096,
            fail_on_clash: true,
            cmd: vec![
                "sh".into(),
                "-c".into(),
                format!(
                    "cp \"$CATBUS_PROJECTION_FILE\" \"{}\" && test -n \"$CATBUS_PROJECTION\"",
                    marker.display()
                ),
            ],
        };
        let code = cmd_guard(&ket_home, gargs_ok, false).unwrap();
        assert_eq!(code, ExitCode::SUCCESS);
        let delivered = fs::read_to_string(&marker).unwrap();
        assert!(delivered.contains("VERIFIED_FACT: Ed25519 required"));
        assert!(!delivered.contains("POISONED_PAYLOAD"));

        // Contested audit MUST block `guard --fail-on-clash` before child runs.
        let clash_audit = serde_json::json!({
            "schema": "ket.audit/v1",
            "schema_version": 1,
            "scope": "store",
            "roots": [],
            "policy": { "cid": "a".repeat(64), "schema": "ket.warrant-policy/v1" },
            "complete": true,
            "nodes": [{
                "cid": ok_node.as_str(),
                "output_cid": ok_blob.as_str(),
                "kind": "reasoning",
                "agent": "claude",
                "standing": "contested",
                "warrant": "unverified",
                "attackers": [bad_node.as_str()],
                "unsettled": [bad_node.as_str()]
            }]
        });
        let clash_path = dir.path().join("clash_audit.json");
        fs::write(&clash_path, serde_json::to_vec(&clash_audit).unwrap()).unwrap();

        let blocked_marker = dir.path().join("must_not_exist.txt");
        let gargs_blocked = GuardArgs {
            cid: None,
            require_artifacts: false,
            require_cdom: false,
            policy: None,
            audit_json: Some(clash_path),
            ket: "ket".into(),
            project_all: false,
            project_roots: vec![],
            support: None,
            required_context: None,
            max_inline_bytes: 4096,
            fail_on_clash: true,
            cmd: vec![
                "sh".into(),
                "-c".into(),
                format!("touch \"{}\"", blocked_marker.display()),
            ],
        };
        assert!(cmd_guard(&ket_home, gargs_blocked, false).is_err());
        assert!(!blocked_marker.exists(), "blocked guard must not run child");
    }

    fn audit_json_text(nodes: serde_json::Value) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "schema": "ket.audit/v1",
            "schema_version": 1,
            "scope": "store",
            "roots": [],
            "policy": { "cid": "a".repeat(64), "schema": "ket.warrant-policy/v1" },
            "complete": true,
            "nodes": nodes,
        }))
        .unwrap()
    }

    fn project_args_for(audit_json: PathBuf) -> ProjectArgs {
        ProjectArgs {
            roots: vec![],
            all: false,
            policy: "mechanical".into(),
            support: None,
            required_context: None,
            audit_json: Some(audit_json),
            ket: "ket".into(),
            max_inline_bytes: 4096,
            fail_on_clash: false,
            pack: false,
            agent: "catbus".into(),
        }
    }

    fn guard_args_for(audit_json: PathBuf, cmd: Vec<String>) -> GuardArgs {
        GuardArgs {
            cid: None,
            require_artifacts: false,
            require_cdom: false,
            policy: None,
            audit_json: Some(audit_json),
            ket: "ket".into(),
            project_all: false,
            project_roots: vec![],
            support: None,
            required_context: None,
            max_inline_bytes: 4096,
            fail_on_clash: false,
            cmd,
        }
    }

    /// `catbus project --fail-on-clash` fails on a contested node, and only
    /// when the flag is given.
    #[test]
    fn project_fail_on_clash_gate() {
        let dir = tempdir().unwrap();
        let ket_home = dir.path().join(".ket");
        let cas = CasStore::init(&ket_home.join("cas")).unwrap();
        let blob = cas.put(b"rate limit is 100/s").unwrap();
        let clash = audit_json_text(serde_json::json!([{
            "cid": "1".repeat(64),
            "output_cid": blob.as_str(),
            "kind": "reasoning",
            "agent": "claude",
            "standing": "contested",
            "warrant": "unverified",
            "attackers": ["2".repeat(64)],
            "unsettled": ["2".repeat(64)]
        }]));
        let clash_path = dir.path().join("clash.json");
        fs::write(&clash_path, clash).unwrap();

        let mut gated = project_args_for(clash_path.clone());
        gated.fail_on_clash = true;
        let err = cmd_project(&ket_home, gated, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("1 contested node(s)"), "{err}");

        // Without the flag the same report projects and exits 0.
        cmd_project(&ket_home, project_args_for(clash_path), false).unwrap();

        // A clash-free report passes the gate.
        let clean = audit_json_text(serde_json::json!([{
            "cid": "1".repeat(64),
            "output_cid": blob.as_str(),
            "kind": "reasoning",
            "agent": "claude",
            "standing": "in",
            "warrant": "model_only"
        }]));
        let clean_path = dir.path().join("clean.json");
        fs::write(&clean_path, clean).unwrap();
        let mut gated = project_args_for(clean_path);
        gated.fail_on_clash = true;
        cmd_project(&ket_home, gated, false).unwrap();
    }

    /// Regression: an `--audit-json` file whose `output_cid` (or node `cid`)
    /// is a path made `project`, `project --pack` and `guard` read a file
    /// outside the store. They now refuse the report, store nothing and do
    /// not launch the guarded command.
    #[test]
    fn project_and_guard_refuse_audit_cids_that_are_paths() {
        let dir = tempdir().unwrap();
        let ket_home = dir.path().join(".ket");
        let cas = CasStore::init(&ket_home.join("cas")).unwrap();
        let outside = dir.path().join("outside.txt");
        fs::write(&outside, "OUTSIDE_STORE_MARKER").unwrap();
        let absolute = outside.to_str().unwrap().to_string();
        let traversal = "../../outside.txt".to_string();
        assert!(cas.root().join(&absolute).is_file());
        assert!(cas.root().join(&traversal).is_file());
        let blobs_before = cas.list().unwrap().len();

        let good = "1".repeat(64);
        let cases = [
            (good.as_str(), absolute.as_str(), "nodes[0].output_cid"),
            (good.as_str(), traversal.as_str(), "nodes[0].output_cid"),
            (absolute.as_str(), good.as_str(), "nodes[0].cid"),
            (traversal.as_str(), good.as_str(), "nodes[0].cid"),
        ];
        for (i, (cid, output_cid, field)) in cases.into_iter().enumerate() {
            let audit = audit_json_text(serde_json::json!([{
                "cid": cid,
                "output_cid": output_cid,
                "kind": "reasoning",
                "agent": "claude",
                "standing": "in",
                "warrant": "verified_mechanical"
            }]));
            let path = dir.path().join(format!("hostile-{i}.json"));
            fs::write(&path, audit).unwrap();

            let mut pargs = project_args_for(path.clone());
            pargs.pack = true;
            let err = cmd_project(&ket_home, pargs, false)
                .unwrap_err()
                .to_string();
            assert!(err.contains(field), "{err}");
            assert!(err.contains("not a content id"), "{err}");

            let marker = dir.path().join(format!("child-ran-{i}"));
            let gargs = guard_args_for(
                path,
                vec![
                    "sh".into(),
                    "-c".into(),
                    format!("touch \"{}\"", marker.display()),
                ],
            );
            let err = cmd_guard(&ket_home, gargs, false).unwrap_err().to_string();
            assert!(err.contains(field), "{err}");
            assert!(!marker.exists(), "guard must not run the child");
        }
        assert_eq!(
            cas.list().unwrap().len(),
            blobs_before,
            "a refused report must not store a projection"
        );
    }

    /// `--require-artifacts` / `--require-cdom` check the handoff packet; a
    /// projection-only guard has no packet, so it refuses instead of skipping
    /// the check.
    #[test]
    fn guard_require_flags_need_a_handoff_cid() {
        let dir = tempdir().unwrap();
        let ket_home = dir.path().join(".ket");
        CasStore::init(&ket_home.join("cas")).unwrap();
        let path = dir.path().join("empty.json");
        fs::write(&path, audit_json_text(serde_json::json!([]))).unwrap();

        for (artifacts, cdom) in [(true, false), (false, true)] {
            let marker = dir.path().join(format!("ran-{artifacts}-{cdom}"));
            let mut gargs = guard_args_for(
                path.clone(),
                vec![
                    "sh".into(),
                    "-c".into(),
                    format!("touch \"{}\"", marker.display()),
                ],
            );
            gargs.require_artifacts = artifacts;
            gargs.require_cdom = cdom;
            let err = cmd_guard(&ket_home, gargs, false).unwrap_err().to_string();
            // cmd_guard falls back to CATBUS_CID; the message is only this
            // one when the test environment does not set it.
            if std::env::var_os("CATBUS_CID").is_none() {
                assert!(err.contains("check a handoff packet"), "{err}");
            }
            assert!(!marker.exists(), "guard must not run the child");
        }
    }

    /// A saved audit already fixes policy and scope, so the options that drive
    /// a live `ket dag audit` are refused next to `--audit-json` rather than
    /// silently ignored. Defaults do not count as a conflict.
    #[test]
    fn audit_json_conflicts_with_live_audit_options() {
        let parses = |args: &[&str]| Cli::try_parse_from(args.iter().copied()).is_ok();

        assert!(parses(&["catbus", "project", "--audit-json", "a.json"]));
        assert!(parses(&[
            "catbus",
            "project",
            "--audit-json",
            "a.json",
            "--fail-on-clash",
            "--pack"
        ]));
        for extra in [
            vec!["--policy", "mechanical"],
            vec!["--all"],
            vec!["--support", "any"],
            vec!["--required-context", "ctx"],
            vec!["1111"],
        ] {
            let mut args = vec!["catbus", "project", "--audit-json", "a.json"];
            args.extend(extra.iter().copied());
            assert!(!parses(&args), "project accepted {extra:?}");
        }

        assert!(parses(&["catbus", "guard", "--audit-json", "a.json"]));
        assert!(parses(&[
            "catbus",
            "guard",
            "--audit-json",
            "a.json",
            "--fail-on-clash",
            "--",
            "true"
        ]));
        for extra in [
            vec!["--policy", "mechanical"],
            vec!["--project-all"],
            vec!["--project-root", "1111"],
            vec!["--support", "any"],
            vec!["--required-context", "ctx"],
        ] {
            let mut args = vec!["catbus", "guard", "--audit-json", "a.json"];
            args.extend(extra.iter().copied());
            assert!(!parses(&args), "guard accepted {extra:?}");
        }
    }

    /// End to end over the captured rewind-after-pack fixtures (see
    /// `stored_projection_does_not_re_expose_a_rewound_payload` in project.rs):
    /// neither `project` output nor what `guard` hands to the child contains
    /// the payload of the node that was rewound after the projection was stored.
    #[test]
    fn guard_does_not_hand_a_rewound_payload_to_the_child() {
        let fixtures =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rewind-after-pack");
        let cases: [(&str, &[&str]); 2] = [
            (
                "a-contested-at-pack",
                &[
                    "REWOUND_PAYLOAD_A: rate limit is 100 requests per second",
                    "rate limit is 10 requests per second",
                    "refutation of the 100/s claim, resting on the 10/s claim",
                ],
            ),
            (
                "b-support-any",
                &[
                    "REWOUND_PAYLOAD_B: retries are safe because the endpoint is idempotent",
                    "the endpoint returns 429 when the limit is hit",
                ],
            ),
        ];
        for (name, payloads) in cases {
            let dir = tempdir().unwrap();
            let ket_home = dir.path().join(".ket");
            let cas = CasStore::init(&ket_home.join("cas")).unwrap();
            for payload in payloads {
                cas.put(payload.as_bytes()).unwrap();
            }
            let stored = fs::read(fixtures.join(format!("{name}.stored-projection.json"))).unwrap();
            assert!(String::from_utf8_lossy(&stored).contains("REWOUND_PAYLOAD"));
            cas.put(&stored).unwrap();
            let audit_path = fixtures.join(format!("{name}.audit.json"));

            cmd_project(&ket_home, project_args_for(audit_path.clone()), false).unwrap();

            let seen = dir.path().join("child_saw.txt");
            let gargs = guard_args_for(
                audit_path,
                vec![
                    "sh".into(),
                    "-c".into(),
                    format!(
                        "cp \"$CATBUS_PROJECTION_FILE\" \"{}\" && printf %s \"$CATBUS_PROJECTION\" >> \"{}\"",
                        seen.display(),
                        seen.display()
                    ),
                ],
            );
            assert_eq!(
                cmd_guard(&ket_home, gargs, false).unwrap(),
                ExitCode::SUCCESS
            );
            let delivered = fs::read_to_string(&seen).unwrap();
            assert!(
                delivered.contains("REWOUND / INVALIDATED"),
                "{name}:\n{delivered}"
            );
            assert!(
                delivered.contains("stored catbus projection, never inlined"),
                "{name}"
            );
            assert!(
                delivered.contains(payloads[1]),
                "{name}: standing payload missing"
            );
            assert!(
                !delivered.contains("REWOUND_PAYLOAD"),
                "{name}:\n{delivered}"
            );
        }
    }
}
