use anyhow::Result;
use cidiff::{cache::Cache, github, verdict};
use clap::Parser;

/// Did my change break CI? Read-only: never reruns jobs or posts anything.
#[derive(Parser)]
#[command(version)]
struct Args {
    /// Link to a failed run: https://github.com/owner/repo/actions/runs/123
    url: String,
    /// Print JSON
    #[arg(long)]
    json: bool,
    /// Use only what was known when the run failed
    #[arg(long)]
    no_hindsight: bool,
}

fn run() -> Result<()> {
    let args = Args::parse();
    let url = github::parse_url(&args.url)?;
    let cache = Cache::open(&Cache::default_path()?)?;
    let gh = github::GitHub::new("https://api.github.com", &url.repo, github::token(), cache, false)?;
    let report = verdict::analyze(&gh, &url.repo, url.run, url.attempt, args.no_hindsight)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", verdict::render(&report));
    }
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("cidiff: {e:#}");
        std::process::exit(2);
    }
}
