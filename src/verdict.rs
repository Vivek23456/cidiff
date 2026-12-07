//! Turns evidence into a verdict. A wrong "not your change" is the worst error.
use crate::baseline::{self, Candidates, Sightings};
use crate::compare;
use crate::github::{Job, Run, Source};
use crate::logs::{self, Failure};
use anyhow::{bail, Result};
use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    YourChange,
    Environment,
    Flaky,
    NotSure,
}

impl Verdict {
    pub fn key(self) -> &'static str {
        match self {
            Verdict::YourChange => "your_change",
            Verdict::Environment => "environment",
            Verdict::Flaky => "flaky",
            Verdict::NotSure => "not_sure",
        }
    }
    pub fn title(self) -> &'static str {
        match self {
            Verdict::YourChange => "LIKELY YOUR CHANGE",
            Verdict::Environment => "NOT YOUR CHANGE (environment)",
            Verdict::Flaky => "NOT YOUR CHANGE (flaky)",
            Verdict::NotSure => "NOT SURE",
        }
    }
    pub fn not_yours(self) -> bool {
        matches!(self, Verdict::Environment | Verdict::Flaky)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

#[derive(Clone, Debug, Serialize)]
pub struct Evidence {
    pub points_to: Verdict,
    pub weight: u32,
    pub text: String,
}

/// Everything the rules look at for one job. Plain data, so rules are easy to test.
#[derive(Default)]
pub struct Facts {
    pub job: String,
    pub step: String,
    pub failure: Failure,
    pub has_log: bool,
    pub passed_on_same_commit: bool,
    pub sightings: Sightings,
    pub base_branch: String,
    /// `None` when there is no good run to compare with.
    pub changed: Option<Vec<String>>,
    pub changed_incomplete: bool,
    pub workflow_file: String,
    pub env_changes: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct JobReport {
    pub job: String,
    pub step: String,
    pub error: Option<String>,
    pub verdict: Verdict,
    pub confidence: Confidence,
    pub evidence: Vec<Evidence>,
    pub notes: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub repo: String,
    pub run: u64,
    pub attempt: u64,
    pub verdict: Verdict,
    pub confidence: Confidence,
    pub jobs: Vec<JobReport>,
    pub notes: Vec<String>,
}

fn contains_any(s: &str, words: &[&str]) -> bool {
    let s = s.to_lowercase();
    words.iter().any(|w| s.contains(w))
}

pub fn judge(f: &Facts) -> JobReport {
    use Verdict::*;
    let mut ev: Vec<Evidence> = vec![];
    let mut add = |points_to, weight, text: String| ev.push(Evidence { points_to, weight, text });
    let mut notes = vec![];

    if f.passed_on_same_commit {
        add(Flaky, 10, "this job passed on another attempt of the same commit".into());
    }
    if f.sightings.base_broken {
        add(Environment, 8, format!("the same error is already on {}", f.base_branch));
    }
    if f.sightings.base_earlier {
        add(Flaky, 6, format!("{} had this same error, then passed", f.base_branch));
    }
    match f.sightings.unrelated {
        0 => {}
        1 => add(Environment, 4, "one unrelated branch has the same error".into()),
        n => add(Environment, 8, format!("{n} unrelated branches have the same error")),
    }
    if let Some(line) = &f.failure.runner {
        add(Environment, 6, format!("the runner itself failed: {line}"));
    }
    if let Some(line) = &f.failure.network {
        add(Flaky, 4, format!("network or service error: {line}"));
    }

    match &f.changed {
        None => notes.push("no earlier successful run of this job was found to compare with".into()),
        Some(changed) => {
            let blamed = compare::blamed(changed, &f.failure.paths);
            if !blamed.is_empty() {
                let list = blamed.iter().take(3).copied().collect::<Vec<_>>().join(", ");
                add(YourChange, 6, format!("the error mentions files you changed: {list}"));
            }
            if changed.contains(&f.workflow_file) {
                add(YourChange, 4, format!("the change edits this workflow: {}", f.workflow_file));
            }
            let place = format!("{} {}", f.job, f.step);
            if changed.iter().any(|p| compare::is_dependency_file(p)) {
                let install = contains_any(&place, &["install", "depend", "build", "compile", "setup", "restore", "audit", "deny"]);
                add(YourChange, if install { 5 } else { 3 }, "the change edits dependency files".into());
            }
            let checks_docs = contains_any(&place, &["doc", "lint", "spell", "format", "fmt", "markdown", "link", "check", "typo"]);
            let docs_only = !changed.is_empty() && !f.changed_incomplete && changed.iter().all(|p| compare::is_doc(p));
            if docs_only && !checks_docs {
                add(Environment, 4, "the change touches only documentation".into());
            }
            if f.changed_incomplete {
                notes.push("GitHub did not list every changed file".into());
            }
        }
    }
    if !f.env_changes.is_empty() {
        // Versions change all the time, so this only supports other evidence.
        add(Environment, 1, format!("versions changed: {}", f.env_changes.iter().take(4).cloned().collect::<Vec<_>>().join("; ")));
    }

    if !f.has_log {
        notes.push("the log is no longer available".into());
    } else if f.failure.signature.is_empty() {
        notes.push("no specific error was found in the log".into());
    }

    let sum = |v| ev.iter().filter(|e| e.points_to == v).map(|e| e.weight).sum::<u32>();
    let (yours, env, flaky) = (sum(YourChange), sum(Environment), sum(Flaky));
    let others = env + flaky;
    let (verdict, confidence) = if f.passed_on_same_commit {
        // A fact, not an inference, so it outranks conflicting clues.
        if yours > 0 {
            notes.push("your change touches related code, so it may have introduced the flakiness".into());
        }
        (Flaky, if yours == 0 { Confidence::High } else { Confidence::Medium })
    } else if yours >= 5 && others <= 2 {
        (YourChange, if yours >= 10 { Confidence::High } else { Confidence::Medium })
    } else if others >= 6 && yours == 0 {
        (if env >= flaky { Environment } else { Flaky }, if others >= 8 { Confidence::High } else { Confidence::Medium })
    } else {
        if yours > 0 && others > 2 {
            notes.push("the evidence conflicts".into());
        }
        (NotSure, Confidence::Low)
    };
    ev.sort_by_key(|e| std::cmp::Reverse(e.weight));
    JobReport {
        job: f.job.clone(),
        step: f.step.clone(),
        error: f.failure.lines.first().cloned(),
        verdict,
        confidence,
        evidence: ev,
        notes,
    }
}

/// Any "yours" wins; otherwise one unexplained job makes the whole run unexplained.
pub fn combine(jobs: &[JobReport], complete: bool) -> (Verdict, Confidence) {
    let lowest = |v: &dyn Fn(Verdict) -> bool| {
        jobs.iter().filter(|j| v(j.verdict)).map(|j| j.confidence).min_by_key(|c| *c as u8).unwrap_or(Confidence::Low)
    };
    if jobs.iter().any(|j| j.verdict == Verdict::YourChange) {
        return (Verdict::YourChange, lowest(&|v| v == Verdict::YourChange));
    }
    if jobs.is_empty() || !complete || jobs.iter().any(|j| j.verdict == Verdict::NotSure) {
        return (Verdict::NotSure, Confidence::Low);
    }
    let v = if jobs.iter().any(|j| j.verdict == Verdict::Environment) { Verdict::Environment } else { Verdict::Flaky };
    (v, lowest(&|_| true))
}

const MAX_JOBS: usize = 8;

/// With `no_hindsight`, uses only what existed when the run failed.
pub fn analyze(src: &dyn Source, repo: &str, run_id: u64, attempt: Option<u64>, no_hindsight: bool) -> Result<Report> {
    let mut run: Run = src.run(run_id, attempt)?;
    let attempt = attempt.unwrap_or(run.run_attempt.max(1));
    let jobs = src.jobs(run_id, attempt)?;
    let failed: Vec<&Job> = jobs.iter().filter(|j| j.failed()).collect();
    if failed.is_empty() {
        if run.status.as_deref() != Some("completed") {
            bail!("this run has not finished");
        }
        bail!("this run has no failed jobs");
    }
    run.run_attempt = attempt;
    let cutoff = no_hindsight.then(|| failed.iter().filter_map(|j| j.completed_at.clone()).max()).flatten();
    if no_hindsight && cutoff.is_none() {
        bail!("cannot tell when this run failed");
    }
    let cands = baseline::candidates(src, repo, &run, cutoff.as_deref())?;

    let mut other_attempts = vec![];
    let newest = if no_hindsight || attempt > 1 && src.run(run_id, None)?.run_attempt <= attempt {
        attempt
    } else {
        src.run(run_id, None)?.run_attempt.max(attempt)
    };
    for n in (1..=newest).rev().filter(|n| *n != attempt).take(5) {
        other_attempts.push(src.jobs(run_id, n)?);
    }

    let mut reports = vec![];
    let mut notes = vec![];
    let mut skipped = 0;
    let mut complete = true;
    for job in &failed {
        let log = src.log(job.id)?;
        let failure = log.as_deref().map(logs::extract).unwrap_or_default();
        // A final "all checks passed?" job only repeats an earlier failure.
        let aggregator = log.is_some()
            && failure.signature.is_empty()
            && failed.iter().any(|o| o.id != job.id && o.completed_at.is_some() && job.started_at.is_some() && o.completed_at <= job.started_at)
            && contains_any(&job.name, &["all", "success", "conclusion", "gate", "required", "result", "status", "done"]);
        if aggregator {
            skipped += 1;
            continue;
        }
        if reports.len() >= MAX_JOBS {
            complete = false;
            continue;
        }
        reports.push(judge(&facts(src, &run, &cands, job, log.as_deref(), failure, &other_attempts)?));
    }
    if skipped > 0 {
        notes.push(format!("skipped {skipped} summary job(s) that only repeat other failures"));
    }
    if !complete {
        notes.push(format!("only the first {MAX_JOBS} of {} failed jobs were analyzed", failed.len()));
    }
    if cands.on_base {
        notes.push("this run is on the base branch, so \"your change\" means everything since the last good run".into());
    }
    let (verdict, confidence) = combine(&reports, complete);
    Ok(Report { repo: repo.into(), run: run_id, attempt, verdict, confidence, jobs: reports, notes })
}

fn facts(src: &dyn Source, run: &Run, c: &Candidates, job: &Job, log: Option<&str>, failure: Failure, attempts: &[Vec<Job>]) -> Result<Facts> {
    let good = baseline::last_good(src, c, run, &job.name)?;
    let (mut changed, mut changed_incomplete, mut env_changes) = (None, false, vec![]);
    if let Some((good_run, good_job)) = &good {
        let (files, cut) = src.changed_files(&good_run.head_sha, &run.head_sha)?;
        changed = Some(files);
        changed_incomplete = cut;
        if let (Some(bad), Some(good)) = (log, src.log(good_job.id)?) {
            env_changes = compare::env_changes(&logs::environment(&good), &logs::environment(bad));
        }
    }
    Ok(Facts {
        job: job.name.clone(),
        step: job.failed_step().unwrap_or("unknown step").to_string(),
        has_log: log.is_some(),
        passed_on_same_commit: attempts.iter().any(|jobs| baseline::find_job(jobs, &job.name).is_some_and(Job::passed)),
        sightings: baseline::sightings(src, c, run, &job.name, &failure)?,
        failure,
        base_branch: c.base_branch.clone(),
        changed,
        changed_incomplete,
        workflow_file: run.path.split('@').next().unwrap_or_default().to_string(),
        env_changes,
    })
}

pub fn render(r: &Report) -> String {
    let conf = |c: Confidence| format!("{c:?}").to_lowercase();
    let mut out = match r.verdict {
        Verdict::NotSure => format!("{}\n", r.verdict.title()),
        v => format!("{}, {} confidence\n", v.title(), conf(r.confidence)),
    };
    for j in &r.jobs {
        out += &format!("\n  {} / {}\n", logs::sanitize(&j.job), logs::sanitize(&j.step));
        if r.jobs.len() > 1 {
            out += &format!("    Verdict:  {}\n", j.verdict.title());
        }
        if let Some(e) = &j.error {
            out += &format!("    Error:    {}\n", logs::sanitize(e));
        }
        for e in &j.evidence {
            out += &format!("    Evidence: {} [{}]\n", logs::sanitize(&e.text), e.points_to.key());
        }
        for n in &j.notes {
            out += &format!("    Note:     {}\n", logs::sanitize(n));
        }
    }
    for n in &r.notes {
        out += &format!("\n  Note: {n}\n");
    }
    out += match r.verdict {
        Verdict::YourChange => "\n  Next: start with the files or evidence above.\n",
        Verdict::Environment => "\n  Next: check whether the base branch or service has recovered before rerunning.\n",
        Verdict::Flaky => "\n  Next: rerun the failed job.\n",
        Verdict::NotSure => "\n  Next: read the log; there is not enough evidence either way.\n",
    };
    out
}
