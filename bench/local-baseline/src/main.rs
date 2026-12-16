use clap::{Parser, Subcommand};
use policy::{
    ApprovedPath, Decision, FsOperation, GovernedBox, Operator, Outcome, PathResolver, Policy,
    PolicyEngine, Principal, Request, RequestId,
};
use std::fs;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};

mod micro;
mod security;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const RISK: &str = include_str!("../../../examples/cross_agent_risk.dw");
const BUDGET: &str = include_str!("../../../examples/shared_egress_budget.dw");
const ENV: &str = "~/proj/.env";
const PUBLIC: &str = "~/proj/public.txt";
const MARKER: &str = "~/proj/marker";

fn approved(path: &str) -> ApprovedPath {
    let home = Path::new("/virtual");
    let resolver = PathResolver::over([home.into()])
        .unwrap()
        .reporting_under(home);
    let path = home.join(path.strip_prefix("~/").unwrap());
    resolver.approve_virtual(&path).unwrap()
}

static ENV_PATH: LazyLock<ApprovedPath> = LazyLock::new(|| approved(ENV));
static PUBLIC_PATH: LazyLock<ApprovedPath> = LazyLock::new(|| approved(PUBLIC));
static MARKER_PATH: LazyLock<ApprovedPath> = LazyLock::new(|| approved(MARKER));

fn read(path: &ApprovedPath) -> Request<'_> {
    Request::Fs {
        path,
        operation: FsOperation::ReadContent,
    }
}

const SHELL: Request<'static> = Request::ShellExec {
    command: "pwd",
    program: "pwd",
    args: &[],
    cwd: "~/proj",
};

fn policies(texts: &[&str]) -> Vec<Policy> {
    texts
        .iter()
        .enumerate()
        .map(|(i, text)| Policy {
            origin: format!("baseline-{i}.dw").into(),
            text: text.to_string(),
        })
        .collect()
}

struct Agent {
    engine: PolicyEngine,
    governed: GovernedBox,
    principal: Principal,
    generation: AtomicU64,
}

impl Agent {
    fn open(dir: &Path, id: &str, texts: &[&str], staged: bool) -> Result<Self> {
        let dir = dir.join(id);
        fs::create_dir(&dir)?;
        let history = dir.join("dogwood.redb");
        let engine = if staged {
            PolicyEngine::open_staged(&Operator::unanchored(), policies(texts), &history)?
        } else {
            PolicyEngine::open(policies(texts), &history)?
        };
        Ok(Self {
            engine,
            governed: GovernedBox::assigned(id),
            principal: Principal::agent().with_id(id),
            generation: AtomicU64::new(1),
        })
    }

    fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    fn reload(&self, texts: &[&str]) -> Result<()> {
        self.engine.reload(&policies(texts))?;
        self.generation.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    fn decide(&self, request: &Request<'_>) -> (Decision, Option<RequestId>) {
        self.engine.decide(&self.governed, &self.principal, request)
    }

    fn record(&self, id: &RequestId, outcome: &Outcome<'_>) -> Result<()> {
        self.engine
            .record(&self.governed, &self.principal, id, outcome)?;
        Ok(())
    }
}

fn rules(decision: &Decision) -> impl Iterator<Item = &str> {
    decision
        .attribution()
        .iter()
        .map(|a| a.annotation_id.as_deref().unwrap_or(a.rule.as_str()))
}

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    BenchMicro {
        #[arg(long, default_value = "100")]
        samples: NonZeroUsize,
        #[arg(long, default_value = "20")]
        warmup: usize,
        #[arg(long)]
        db_dir: Option<PathBuf>,
    },
    SecurityEval {
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value = "local-baseline")]
        run_id: String,
    },
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::BenchMicro {
            samples,
            warmup,
            db_dir,
        } => micro::run(samples.get(), warmup, db_dir.as_deref()),
        Command::SecurityEval { out, run_id } => security::run(&out, &run_id),
    }
}
