//! Read-only GitHub access. `Source` is the seam that tests replace.
use crate::{cache::Cache, logs};
use anyhow::{bail, Context, Result};
use reqwest::blocking::Client;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::time::Duration;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RepoName {
    pub full_name: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Actor {
    pub login: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BaseRef {
    #[serde(rename = "ref")]
    pub name: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PullRequest {
    pub base: BaseRef,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Run {
    pub id: u64,
    pub workflow_id: u64,
    pub event: String,
    pub head_branch: Option<String>,
    pub head_sha: String,
    #[serde(default)]
    pub run_attempt: u64,
    pub status: Option<String>,
    pub conclusion: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default)]
    pub path: String,
    pub actor: Option<Actor>,
    pub head_repository: Option<RepoName>,
    /// GitHub leaves this empty for pull requests from forks.
    #[serde(default)]
    pub pull_requests: Vec<PullRequest>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Step {
    pub name: String,
    pub conclusion: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Job {
    pub id: u64,
    pub name: String,
    pub conclusion: Option<String>,
    pub started_at: Option<String>,
    pub completed_at: Option<String>,
    #[serde(default)]
    pub steps: Vec<Step>,
}

impl Job {
    pub fn failed(&self) -> bool {
        matches!(self.conclusion.as_deref(), Some("failure" | "timed_out"))
    }
    pub fn passed(&self) -> bool {
        self.conclusion.as_deref() == Some("success")
    }
    pub fn failed_step(&self) -> Option<&str> {
        self.steps
            .iter()
            .find(|s| matches!(s.conclusion.as_deref(), Some("failure" | "timed_out")))
            .map(|s| s.name.as_str())
    }
}

#[derive(Clone, Debug, Default)]
pub struct RunQuery {
    pub workflow_id: Option<u64>,
    pub branch: Option<String>,
    pub created_before: Option<String>,
    pub status: Option<String>,
}

pub trait Source {
    fn run(&self, id: u64, attempt: Option<u64>) -> Result<Run>;
    fn runs(&self, q: &RunQuery) -> Result<Vec<Run>>;
    fn jobs(&self, run: u64, attempt: u64) -> Result<Vec<Job>>;
    /// `None` when the log has expired or been deleted.
    fn log(&self, job: u64) -> Result<Option<String>>;
    /// Files changed since the merge base. The flag is true if GitHub may have cut the list short.
    fn changed_files(&self, base: &str, head: &str) -> Result<(Vec<String>, bool)>;
    fn default_branch(&self) -> Result<String>;
}

pub struct GitHub {
    http: Client,
    api: String,
    repo: String,
    token: Option<String>,
    cache: Cache,
    /// Cache changeable lists too, so that a benchmark can be reproduced.
    cache_all: bool,
}

#[derive(Serialize, Deserialize)]
struct RunList {
    workflow_runs: Vec<Run>,
}
#[derive(Serialize, Deserialize)]
struct JobList {
    jobs: Vec<Job>,
}
#[derive(Serialize, Deserialize)]
struct RepoInfo {
    default_branch: String,
}
#[derive(Serialize, Deserialize)]
struct ChangedFile {
    filename: String,
    previous_filename: Option<String>,
}
// Deliberately omits patches, so source code is never cached.
#[derive(Serialize, Deserialize)]
struct Comparison {
    #[serde(default)]
    files: Vec<ChangedFile>,
}

pub fn token() -> Option<String> {
    let clean = |s: String| Some(s.trim().to_string()).filter(|s| !s.is_empty());
    std::env::var("GITHUB_TOKEN").ok().and_then(clean).or_else(|| {
        let out = std::process::Command::new("gh").args(["auth", "token"]).output().ok()?;
        out.status.success().then(|| String::from_utf8(out.stdout).ok()).flatten().and_then(clean)
    })
}

impl GitHub {
    pub fn new(api: &str, repo: &str, token: Option<String>, cache: Cache, cache_all: bool) -> Result<Self> {
        let http = Client::builder().user_agent("cidiff").timeout(Duration::from_secs(60)).build()?;
        Ok(GitHub { http, api: api.into(), repo: repo.into(), token, cache, cache_all })
    }

    /// Returns `None` for 404 and 410.
    fn fetch(&self, path: &str) -> Result<Option<String>> {
        let mut req = self.http.get(format!("{}/repos/{}{}", self.api, self.repo, path));
        if let Some(t) = &self.token {
            req = req.bearer_auth(t); // reqwest drops this header on cross-host redirects
        }
        let res = req.send().context("could not reach GitHub")?;
        let status = res.status().as_u16();
        let header = |n: &str| res.headers().get(n).and_then(|v| v.to_str().ok()).map(str::to_string);
        match status {
            200..=299 => Ok(Some(String::from_utf8_lossy(&res.bytes()?).into_owned())),
            404 | 410 => Ok(None),
            403 | 429 if header("x-ratelimit-remaining").as_deref() == Some("0") || header("retry-after").is_some() => {
                bail!(
                    "GitHub rate limit reached (resets at unix time {}). Signing in raises the limit.",
                    header("x-ratelimit-reset").unwrap_or_else(|| "unknown".into())
                )
            }
            401 => bail!("GitHub rejected the token"),
            403 if self.token.is_none() => bail!("GitHub requires sign-in for this: set GITHUB_TOKEN or run `gh auth login`"),
            403 => bail!("the token is not allowed to read {path} in {}", self.repo),
            s => bail!("GitHub returned HTTP {s} for {path}"),
        }
    }

    fn json<T: Serialize + DeserializeOwned>(&self, path: &str, immutable: bool) -> Result<T> {
        let key = format!("{}{}", self.repo, path);
        let cacheable = immutable || self.cache_all;
        if cacheable {
            if let Some(body) = self.cache.get(&key)? {
                return Ok(serde_json::from_str(&body)?);
            }
        }
        let body = self.fetch(path)?.with_context(|| format!("not found on GitHub: {}{}", self.repo, path))?;
        let value: T = serde_json::from_str(&body).with_context(|| format!("unexpected reply from GitHub for {path}"))?;
        if cacheable {
            self.cache.put(&key, &serde_json::to_string(&value)?)?;
        }
        Ok(value)
    }
}

fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

impl Source for GitHub {
    fn run(&self, id: u64, attempt: Option<u64>) -> Result<Run> {
        match attempt {
            Some(n) => self.json(&format!("/actions/runs/{id}/attempts/{n}"), false),
            None => self.json(&format!("/actions/runs/{id}"), false),
        }
    }

    fn runs(&self, q: &RunQuery) -> Result<Vec<Run>> {
        let mut path = match q.workflow_id {
            Some(w) => format!("/actions/workflows/{w}/runs?per_page=50"),
            None => "/actions/runs?per_page=100".to_string(),
        };
        for (name, value) in [
            ("branch", q.branch.clone()),
            ("status", q.status.clone()),
            ("created", q.created_before.as_ref().map(|t| format!("<={t}"))),
        ] {
            if let Some(v) = value {
                path += &format!("&{name}={}", encode(&v));
            }
        }
        Ok(self.json::<RunList>(&path, false)?.workflow_runs)
    }

    fn jobs(&self, run: u64, attempt: u64) -> Result<Vec<Job>> {
        let mut all = vec![];
        for page in 1..=10 {
            let path = format!("/actions/runs/{run}/attempts/{attempt}/jobs?per_page=100&page={page}");
            let jobs = self.json::<JobList>(&path, false)?.jobs;
            let last = jobs.len() < 100;
            all.extend(jobs);
            if last {
                break;
            }
        }
        Ok(all)
    }

    fn log(&self, job: u64) -> Result<Option<String>> {
        let path = format!("/actions/jobs/{job}/logs");
        let key = format!("{}{}", self.repo, path);
        if let Some(body) = self.cache.get(&key)? {
            return Ok(Some(body));
        }
        let Some(raw) = self.fetch(&path)? else { return Ok(None) };
        let clean = logs::redact(&raw);
        self.cache.put(&key, &clean)?;
        Ok(Some(clean))
    }

    fn changed_files(&self, base: &str, head: &str) -> Result<(Vec<String>, bool)> {
        let c: Comparison = self.json(&format!("/compare/{base}...{head}"), true)?;
        let cut = c.files.len() >= 300;
        Ok((c.files.into_iter().flat_map(|f| [Some(f.filename), f.previous_filename]).flatten().collect(), cut))
    }

    fn default_branch(&self) -> Result<String> {
        Ok(self.json::<RepoInfo>("", false)?.default_branch)
    }
}

#[derive(Debug, PartialEq)]
pub struct RunUrl {
    pub repo: String,
    pub run: u64,
    pub attempt: Option<u64>,
}

pub fn parse_url(url: &str) -> Result<RunUrl> {
    let re = regex::Regex::new(
        r"^(?:https?://)?github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/actions/runs/(\d+)(?:/attempts/(\d+))?(?:[/?#].*)?$",
    )?;
    let c = re.captures(url).context("expected a link like https://github.com/owner/repo/actions/runs/123")?;
    Ok(RunUrl { repo: c[1].into(), run: c[2].parse()?, attempt: c.get(3).map(|m| m.as_str().parse()).transpose()? })
}
