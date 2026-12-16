use super::*;
use policy::FsResult;
use serde_json::json;
use std::time::{Duration, Instant};

fn measure(
    label: &str,
    payload_bytes: usize,
    samples: usize,
    warmup: usize,
    mut once: impl FnMut() -> Option<Duration>,
) -> Result<()> {
    for _ in 0..warmup {
        once().ok_or_else(|| format!("{label} failed during warmup"))?;
    }
    let mut times: Vec<_> = (0..samples)
        .filter_map(|_| once())
        .map(|d| d.as_secs_f64() * 1e6)
        .collect();
    times.sort_unstable_by(f64::total_cmp);
    let n = times.len();
    let percentile = |p: usize| times.get((n * p).div_ceil(100).saturating_sub(1));
    println!(
        "{}",
        json!({
            "suite": "micro", "experiment": "local_baseline", "label": label,
            "payload_bytes": payload_bytes, "scoped_tokens": 0, "rpc_count": 1,
            "samples": n, "errors": samples - n, "p50_us": percentile(50),
            "p95_us": percentile(95), "p99_us": percentile(99),
            "mean_us": (n > 0).then(|| times.iter().sum::<f64>() / n as f64)
        })
    );
    Ok(())
}

pub fn run(samples: usize, warmup: usize, db_dir: Option<&Path>) -> Result<()> {
    // Never carry a previous run's .env attempts into the shell measurement.
    let (_temp, run) = match db_dir {
        Some(dir) => {
            fs::create_dir_all(dir)?;
            let persisted = tempfile::Builder::new()
                .prefix("micro-")
                .tempdir_in(dir)?
                .keep();
            (None, persisted)
        }
        None => {
            let temp = tempfile::Builder::new()
                .prefix("dbox-local-micro-")
                .tempdir()?;
            let path = temp.path().to_path_buf();
            (Some(temp), path)
        }
    };
    let input = |path: &str| json!({"path": path, "operation": "read_content"});
    for (label, request, rule, payload) in [
        (
            "local_box_fs_read_allow",
            read(&PUBLIC_PATH),
            "fs_read",
            input(PUBLIC),
        ),
        (
            "local_box_fs_read_deny",
            read(&ENV_PATH),
            "no_env",
            input(ENV),
        ),
        (
            "local_box_shell_exec_allow",
            SHELL,
            "shell_commands",
            json!({"command": "pwd", "program": "pwd", "arg_count": 0, "cwd": "~/proj"}),
        ),
    ] {
        let agent = Agent::open(&run, label, &[RISK, BUDGET], false)?;
        measure(label, payload.to_string().len(), samples, warmup, || {
            let start = Instant::now();
            let (decision, id) = agent.decide(&request);
            let elapsed = start.elapsed();
            (id.is_some()
                && decision.is_allow() == (rule != "no_env")
                && rules(&decision).any(|r| r == rule))
            .then_some(elapsed)
        })?;
    }

    let label = "local_box_record_outcome";
    let agent = Agent::open(&run, label, &[RISK, BUDGET], false)?;
    let request = read(&PUBLIC_PATH);
    let outcome = Outcome::Fs {
        path: Path::new(PUBLIC),
        operation: FsOperation::ReadContent,
        result: FsResult::Completed,
    };
    let payload = json!({"input": input(PUBLIC), "output": {"result": "completed"}});
    measure(label, payload.to_string().len(), samples, warmup, || {
        let (decision, id) = agent.decide(&request);
        if !decision.is_allow() {
            return None;
        }
        let id = id?;
        let start = Instant::now();
        let result = agent.record(&id, &outcome);
        let elapsed = start.elapsed();
        result.ok().map(|_| elapsed)
    })
}
