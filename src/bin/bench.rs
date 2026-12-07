//! Go/no-go benchmark: collect candidate failures, then score hand-reviewed labels.
use anyhow::{bail, Context, Result};
use cidiff::github::{self, GitHub, Run, RunQuery, Source};
use cidiff::{cache::Cache, verdict};
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const LABELS: [&str; 4] = ["your_change", "environment", "flaky", "ambiguous"];

#[derive(Parser)]
struct Args {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Propose cases (resumable) and save their logs before they expire
    Collect {
        #[arg(long, default_value = "bench/repos.txt")]
        repos: PathBuf,
        #[arg(long, default_value = "bench/labels.csv")]
        out: PathBuf,
        #[arg(long, default_value_t = 10)]
        per_repo: usize,
    },
    /// Score the reviewed labels
    Score {
        #[arg(long, default_value = "bench/labels.csv")]
        labels: PathBuf,
        /// tune or heldout
        #[arg(long, default_value = "tune")]
        split: String,
    },
}

#[derive(Serialize, Deserialize)]
struct Case {
    repo: String,
    run: u64,
    attempt: u64,
    split: String,
    suggested: String,
    /// Filled in by hand: your_change, environment, flaky or ambiguous
    label: String,
    note: String,
}

fn client(repo: &str) -> Result<GitHub> {
    let token = github::token().context("set GITHUB_TOKEN: GitHub requires sign-in to download logs")?;
    // Separate from the CLI's cache, because this one freezes changeable lists.
    let path = Cache::default_path()?.with_file_name("bench.db");
    GitHub::new("https://api.github.com", repo, Some(token), Cache::open(&path)?, true)
}

/// (attempt that failed, suggested label). Later results are used for labels only.
fn suggest(run: &Run, later: &[Run]) -> Option<(u64, &'static str)> {
    match (run.conclusion.as_deref(), run.run_attempt) {
        (Some("success"), n) if n > 1 => Some((1, "flaky")),
        (Some("failure"), 1) => later
            .iter()
            .any(|r| {
                r.workflow_id == run.workflow_id
                    && r.head_branch == run.head_branch
                    && r.head_repository.as_ref().map(|h| &h.full_name) == run.head_repository.as_ref().map(|h| &h.full_name)
                    && r.head_sha != run.head_sha
                    && r.created_at > run.created_at
                    && r.conclusion.as_deref() == Some("success")
            })
            .then_some((1, "your_change")),
        _ => None,
    }
}

/// Writes a new file and renames it, so an interruption cannot lose labels.
fn save(out: &Path, cases: &[Case]) -> Result<()> {
    let tmp = out.with_extension("csv.tmp");
    let mut w = csv::Writer::from_path(&tmp)?;
    for c in cases {
        w.serialize(c)?;
    }
    w.flush()?;
    Ok(std::fs::rename(tmp, out)?)
}

fn collect(repos: &Path, out: &Path, per_repo: usize) -> Result<()> {
    // Resumable: existing rows, including reviewed labels, are kept.
    let mut cases: Vec<Case> = match out.exists() {
        true => csv::Reader::from_path(out)?.deserialize().collect::<Result<_, _>>()?,
        false => vec![],
    };
    let list = std::fs::read_to_string(repos).with_context(|| format!("reading {}", repos.display()))?;
    let names = list.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#'));
    for (i, repo) in names.enumerate() {
        let gh = client(repo)?;
        let split = if i % 2 == 0 { "tune" } else { "heldout" };
        let ok = gh.runs(&RunQuery { status: Some("success".into()), ..Default::default() })?;
        let bad = gh.runs(&RunQuery { status: Some("failure".into()), ..Default::default() })?;
        let count = |cases: &[Case], s: &str| cases.iter().filter(|c| c.repo == repo && c.suggested == s).count();
        for run in ok.iter().chain(&bad) {
            let Some((attempt, suggested)) = suggest(run, &ok) else { continue };
            let known = cases.iter().any(|c| c.repo == repo && c.run == run.id);
            if known || count(&cases, suggested) >= per_repo / 2 {
                continue;
            }
            // Analyzing now saves the logs; a case that cannot be analyzed is not usable.
            if let Err(e) = verdict::analyze(&gh, repo, run.id, Some(attempt), true) {
                let msg = format!("{e:#}");
                if msg.contains("rate limit") {
                    return Err(e.context("stopped early; run collect again to continue"));
                }
                eprintln!("skipping {repo} run {}: {msg}", run.id);
                continue;
            }
            cases.push(Case {
                repo: repo.into(),
                run: run.id,
                attempt,
                split: split.into(),
                suggested: suggested.into(),
                label: String::new(),
                note: String::new(),
            });
            save(out, &cases)?;
        }
        eprintln!(
            "{repo} [{split}]: {} likely flaky, {} likely your change",
            count(&cases, "flaky"),
            count(&cases, "your_change")
        );
    }
    Ok(())
}

fn percent(n: usize, d: usize) -> String {
    if d == 0 { "n/a".into() } else { format!("{:.0}% ({n}/{d})", 100.0 * n as f64 / d as f64) }
}

fn score(path: &Path, split: &str) -> Result<()> {
    if !["tune", "heldout"].contains(&split) {
        bail!("split must be tune or heldout");
    }
    let cases: Vec<Case> = csv::Reader::from_path(path)?.deserialize().collect::<Result<_, _>>()?;
    let cases: Vec<_> = cases.into_iter().filter(|c| c.split == split).collect();
    let (mut total, mut unreviewed, mut ambiguous, mut errors) = (0, 0, 0, 0);
    let (mut answered, mut right, mut cleared, mut cleared_right) = (0, 0, 0, 0);
    for c in &cases {
        match c.label.as_str() {
            "" => { unreviewed += 1; continue }
            "ambiguous" => { ambiguous += 1; continue }
            l if !LABELS.contains(&l) => bail!("unknown label {l:?} for run {}", c.run),
            _ => {}
        }
        total += 1;
        let v = match verdict::analyze(&client(&c.repo)?, &c.repo, c.run, Some(c.attempt), true) {
            Ok(r) => r.verdict,
            Err(e) => { eprintln!("error: {} run {}: {e:#}", c.repo, c.run); errors += 1; continue }
        };
        let is_yours = c.label == "your_change";
        if v != verdict::Verdict::NotSure {
            answered += 1;
            right += usize::from(v.not_yours() != is_yours);
        }
        if v.not_yours() {
            cleared += 1;
            cleared_right += usize::from(!is_yours);
        }
        println!("{:<40} {:<12} label={:<12} verdict={}", c.repo, c.run, c.label, v.key());
    }
    println!("\n{split}: {total} scored, {unreviewed} unreviewed, {ambiguous} ambiguous, {errors} errors");
    println!("\"not your change\" correct: {} (goal 90%)", percent(cleared_right, cleared));
    println!("gave a verdict:            {} (goal 40%)", percent(answered, total));
    println!("correct when it answered:  {}", percent(right, answered));
    if errors + unreviewed > 0 || total == 0 {
        println!("INCOMPLETE: do not use this to decide");
    }
    Ok(())
}

fn main() -> Result<()> {
    match Args::parse().cmd {
        Cmd::Collect { repos, out, per_repo } => collect(&repos, &out, per_repo),
        Cmd::Score { labels, split } => score(&labels, &split),
    }
}
