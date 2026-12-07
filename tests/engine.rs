use anyhow::{Context, Result};
use cidiff::cache::Cache;
use cidiff::github::*;
use cidiff::logs;
use cidiff::verdict::{analyze, Verdict};
use std::collections::HashMap;
use std::io::{Read, Write};

const REPO: &str = "org/app";

#[derive(Default)]
struct Fake {
    runs: Vec<Run>,
    jobs: HashMap<(u64, u64), Vec<Job>>,
    logs: HashMap<u64, String>,
    changed: Vec<String>,
}

impl Source for Fake {
    fn run(&self, id: u64, attempt: Option<u64>) -> Result<Run> {
        let mut r = self.runs.iter().find(|r| r.id == id).cloned().context("no run")?;
        r.run_attempt = attempt.unwrap_or(r.run_attempt);
        Ok(r)
    }
    fn runs(&self, q: &RunQuery) -> Result<Vec<Run>> {
        let mut v: Vec<Run> = self.runs.iter().filter(|r| q.branch.is_none() || q.branch == r.head_branch).cloned().collect();
        v.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        Ok(v)
    }
    fn jobs(&self, run: u64, attempt: u64) -> Result<Vec<Job>> {
        Ok(self.jobs.get(&(run, attempt)).cloned().unwrap_or_default())
    }
    fn log(&self, job: u64) -> Result<Option<String>> {
        Ok(self.logs.get(&job).cloned())
    }
    fn changed_files(&self, _: &str, _: &str) -> Result<(Vec<String>, bool)> {
        Ok((self.changed.clone(), false))
    }
    fn default_branch(&self) -> Result<String> {
        Ok("main".into())
    }
}

fn run(id: u64, hour: u64, branch: &str, ok: bool) -> Run {
    Run {
        id,
        workflow_id: 1,
        event: if branch == "main" { "push" } else { "pull_request" }.into(),
        head_branch: Some(branch.into()),
        head_sha: format!("sha{id}"),
        run_attempt: 1,
        status: Some("completed".into()),
        conclusion: Some(if ok { "success" } else { "failure" }.into()),
        created_at: format!("2026-12-01T{hour:02}:00:00Z"),
        updated_at: format!("2026-12-01T{hour:02}:30:00Z"),
        path: ".github/workflows/ci.yml".into(),
        actor: Some(Actor { login: format!("user-{branch}") }),
        head_repository: Some(RepoName { full_name: REPO.into() }),
        pull_requests: vec![],
    }
}

impl Fake {
    /// Adds a run with one job, whose id is run * 10 + attempt.
    fn with(mut self, r: Run, job: &str, log: &str) -> Self {
        let ok = r.conclusion.as_deref() == Some("success");
        self = self.attempt(r.id, r.run_attempt, job, ok, &r.updated_at.clone());
        self.logs.insert(r.id * 10 + r.run_attempt, log.into());
        self.runs.push(r);
        self
    }
    fn attempt(mut self, run: u64, n: u64, job: &str, ok: bool, done: &str) -> Self {
        let c = Some(if ok { "success" } else { "failure" }.to_string());
        self.jobs.entry((run, n)).or_default().push(Job {
            id: run * 10 + n,
            name: job.into(),
            conclusion: c.clone(),
            started_at: Some(done.into()),
            completed_at: Some(done.into()),
            steps: vec![Step { name: "Run tests".into(), conclusion: c }],
        });
        self
    }
    fn changed(mut self, f: &[&str]) -> Self {
        self.changed = f.iter().map(|s| s.to_string()).collect();
        self
    }
    fn verdict(&self, id: u64) -> Verdict {
        analyze(self, REPO, id, None, false).unwrap().verdict
    }
}

fn log(err: &str) -> String {
    format!("2026-12-01T10:00:00.1Z ##[group]Run make test\n2026-12-01T10:00:00.2Z ##[endgroup]\n2026-12-01T10:00:01.1Z {err}\n2026-12-01T10:00:02.1Z ##[error]Process completed with exit code 1.\n")
}

const SSL: &str = "error: libssl.so.1.1: cannot open shared object file";

#[test]
fn error_in_changed_file_is_yours() {
    let f = Fake::default()
        .with(run(1, 8, "main", true), "test", "")
        .with(run(2, 10, "feat", false), "test", &log("src/parser.rs:10:5: error: mismatched types in expression"))
        .changed(&["src/parser.rs"]);
    assert_eq!(f.verdict(2), Verdict::YourChange);
}

#[test]
fn broken_base_is_environment() {
    let f = Fake::default()
        .with(run(1, 7, "main", true), "test", "")
        .with(run(2, 8, "main", false), "test", &log(SSL))
        .with(run(3, 10, "feat", false), "test", &log(SSL))
        .changed(&["src/a.rs"]);
    assert_eq!(f.verdict(3), Verdict::Environment);
}

#[test]
fn different_error_on_base_is_not_evidence() {
    let f = Fake::default()
        .with(run(1, 7, "main", true), "test", "")
        .with(run(2, 8, "main", false), "test", &log("AssertionError: totals differ in invoice"))
        .with(run(3, 10, "feat", false), "test", &log(SSL))
        .changed(&["src/a.rs"]);
    assert_eq!(f.verdict(3), Verdict::NotSure);
}

#[test]
fn generic_errors_never_match() {
    let f = Fake::default()
        .with(run(1, 7, "main", true), "test", "")
        .with(run(2, 8, "main", false), "test", &log("FAILED"))
        .with(run(3, 10, "feat", false), "test", &log("FAILED"))
        .changed(&["src/a.rs"]);
    assert_eq!(f.verdict(3), Verdict::NotSure);
}

#[test]
fn fork_branch_named_main_is_not_the_base() {
    let mut fork = run(2, 8, "main", false);
    fork.event = "pull_request".into();
    fork.head_repository = Some(RepoName { full_name: "someone/app".into() });
    let f = Fake::default()
        .with(run(1, 7, "main", true), "test", "")
        .with(fork, "test", &log(SSL))
        .with(run(3, 10, "feat", false), "test", &log(SSL))
        .changed(&["src/a.rs"]);
    assert_eq!(f.verdict(3), Verdict::NotSure); // one unrelated sighting is not enough
}

#[test]
fn two_unrelated_branches_are_environment_but_own_branches_are_not() {
    let base = || Fake::default().with(run(1, 7, "main", true), "test", "").changed(&["src/a.rs"]);
    let f = base()
        .with(run(2, 8, "x", false), "test", &log(SSL))
        .with(run(3, 9, "y", false), "test", &log(SSL))
        .with(run(4, 10, "feat", false), "test", &log(SSL));
    assert_eq!(f.verdict(4), Verdict::Environment);

    let mine = |id, h, b| { let mut r = run(id, h, b, false); r.actor = Some(Actor { login: "me".into() }); r };
    let f = base()
        .with(mine(2, 8, "x"), "test", &log(SSL))
        .with(mine(3, 9, "y"), "test", &log(SSL))
        .with(mine(4, 10, "feat"), "test", &log(SSL));
    assert_eq!(f.verdict(4), Verdict::NotSure);
}

#[test]
fn rerun_pass_is_flaky_but_invisible_without_hindsight() {
    let mut f = Fake::default()
        .with(run(1, 7, "main", true), "test", "")
        .with(run(2, 10, "feat", false), "test", &log("error: element never became visible"))
        .attempt(2, 2, "test", true, "2026-12-01T12:00:00Z")
        .changed(&["src/a.rs"]);
    f.runs.iter_mut().find(|r| r.id == 2).unwrap().run_attempt = 2;
    assert_eq!(analyze(&f, REPO, 2, Some(1), false).unwrap().verdict, Verdict::Flaky);
    assert_eq!(analyze(&f, REPO, 2, Some(1), true).unwrap().verdict, Verdict::NotSure);
}

#[test]
fn no_hindsight_ignores_runs_finished_later() {
    let mut late = run(2, 8, "main", false);
    late.updated_at = "2026-12-02T00:00:00Z".into();
    let f = Fake::default()
        .with(run(1, 7, "main", true), "test", "")
        .with(late, "test", &log(SSL))
        .with(run(3, 10, "feat", false), "test", &log(SSL))
        .changed(&["src/a.rs"]);
    assert_eq!(analyze(&f, REPO, 3, None, true).unwrap().verdict, Verdict::NotSure);
    assert_eq!(analyze(&f, REPO, 3, None, false).unwrap().verdict, Verdict::Environment);
}

#[test]
fn conflicting_evidence_is_not_sure() {
    let e = "src/a.rs:1: error: cannot find value in this scope";
    let f = Fake::default()
        .with(run(1, 7, "main", true), "test", "")
        .with(run(2, 8, "main", false), "test", &log(e))
        .with(run(3, 10, "feat", false), "test", &log(e))
        .changed(&["src/a.rs"]);
    assert_eq!(f.verdict(3), Verdict::NotSure);
}

#[test]
fn expired_log_or_no_good_run_is_not_sure() {
    let mut f = Fake::default().with(run(1, 7, "main", true), "test", "").with(run(2, 10, "feat", false), "test", "").changed(&["src/a.rs"]);
    f.logs.remove(&21);
    let r = analyze(&f, REPO, 2, None, false).unwrap();
    assert_eq!(r.verdict, Verdict::NotSure);
    assert!(r.jobs[0].notes.iter().any(|n| n.contains("no longer available")));

    let f = Fake::default().with(run(2, 10, "feat", false), "test", &log("src/a.rs:1: error: bad")).changed(&["src/a.rs"]);
    let r = analyze(&f, REPO, 2, None, false).unwrap();
    assert_eq!(r.verdict, Verdict::NotSure);
    assert!(r.jobs[0].notes.iter().any(|n| n.contains("no earlier successful run")));
}

#[test]
fn matrix_entries_are_compared_separately() {
    let f = Fake::default()
        .with(run(1, 7, "main", true), "test (linux)", "")
        .with(run(2, 8, "main", false), "test (windows)", &log(SSL))
        .with(run(3, 10, "feat", false), "test (linux)", &log(SSL))
        .changed(&["src/a.rs"]);
    assert_eq!(f.verdict(3), Verdict::NotSure);
}

#[test]
fn one_unexplained_job_blocks_not_your_change() {
    let mut f = Fake::default()
        .with(run(1, 7, "main", true), "test", "")
        .with(run(2, 8, "main", false), "test", &log(SSL))
        .with(run(3, 10, "feat", false), "test", &log(SSL))
        .changed(&["src/a.rs"]);
    f.jobs.get_mut(&(3, 1)).unwrap().push(Job { id: 999, name: "lint".into(), conclusion: Some("failure".into()), ..Default::default() });
    assert_eq!(f.verdict(3), Verdict::NotSure);
}

#[test]
fn passing_run_is_an_error() {
    let f = Fake::default().with(run(1, 7, "main", true), "test", "");
    assert!(analyze(&f, REPO, 1, None, false).is_err());
}

#[test]
fn echoed_script_is_not_an_error() {
    let l = "Z\n##[group]Run check.sh\necho 'error: fake failure from script'\n##[endgroup]\nreal error: widget exploded badly\n##[error]Process completed with exit code 1.\nPost job error: cleanup failed here\n";
    let f = logs::extract(l);
    assert_eq!(f.lines, ["real error: widget exploded badly"]);
}

#[test]
fn signatures_ignore_noise() {
    let a = logs::extract(&log("error: request 1234 to /home/runner/work/app/app/x failed after 3.2s"));
    let b = logs::extract(&log("error: request 99 to /home/runner/work/app/app/x failed after 11s"));
    assert!(a.same_as(&b));
}

#[test]
fn terminal_escapes_are_removed() {
    assert_eq!(logs::sanitize("\x1b[31mred\x1b[0m\x1b]0;title\x07!\u{9b}2J"), "red!2J");
}

#[test]
fn environment_versions() {
    let l = "##[group]Runner Image\nImage: ubuntu-24.04\nVersion: 20261201.1.0\n##[endgroup]\nrustc 1.93.1 (abc)\n";
    let e = logs::environment(l);
    assert_eq!(e["runner image version"], "20261201.1.0");
    assert_eq!(e["rustc"], "1.93.1");
}

#[test]
fn urls() {
    let u = parse_url("https://github.com/a/b/actions/runs/12/attempts/3").unwrap();
    assert_eq!((u.repo.as_str(), u.run, u.attempt), ("a/b", 12, Some(3)));
    assert_eq!(parse_url("https://github.com/a/b/actions/runs/12/job/9?pr=1").unwrap().run, 12);
    assert!(parse_url("https://evil.com/github.com/a/b/actions/runs/12").is_err());
}

/// Serves one canned HTTP response.
fn serve(response: String) -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = format!("http://{}", l.local_addr().unwrap());
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let _ = s.read(&mut [0; 4096]);
        s.write_all(response.as_bytes()).unwrap();
    });
    addr
}

#[test]
fn rate_limit_is_explained() {
    let api = serve("HTTP/1.1 403 Forbidden\r\nx-ratelimit-remaining: 0\r\nx-ratelimit-reset: 99\r\ncontent-length: 0\r\n\r\n".into());
    let gh = GitHub::new(&api, REPO, None, Cache::in_memory().unwrap(), false).unwrap();
    assert!(gh.log(1).unwrap_err().to_string().contains("rate limit"));
}

#[test]
fn expired_log_is_none() {
    let api = serve("HTTP/1.1 410 Gone\r\ncontent-length: 0\r\n\r\n".into());
    let gh = GitHub::new(&api, REPO, None, Cache::in_memory().unwrap(), false).unwrap();
    assert!(gh.log(1).unwrap().is_none());
}

#[test]
fn secrets_never_reach_the_cache_file() {
    // Assembled at runtime so that secret scanners do not flag this file.
    let gh_token = format!("ghp_{}", "a1B2".repeat(9));
    let body = format!("token {gh_token}\nDB_PASSWORD=hunter2secret\nhttps://bob:s3cretpw@host/x\nAuthorization: Bearer abcdefgh12345678\nerror: boom\n");
    let api = serve(format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}", body.len()));
    let dir = std::env::temp_dir().join(format!("cidiff-test-{}", std::process::id()));
    let path = dir.join("cache.db");
    let gh = GitHub::new(&api, REPO, None, Cache::open(&path).unwrap(), false).unwrap();
    let out = gh.log(1).unwrap().unwrap();
    drop(gh);
    let disk = String::from_utf8_lossy(&std::fs::read(&path).unwrap()).into_owned();
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(disk.contains("error: boom"));
    for secret in [gh_token.as_str(), "hunter2secret", "s3cretpw", "abcdefgh12345678"] {
        assert!(!out.contains(secret) && !disk.contains(secret), "leaked {secret}");
    }
}
