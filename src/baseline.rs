//! Finds comparable runs: the last good one, and earlier ones with the same failure.
use crate::github::{Job, Run, RunQuery, Source};
use crate::logs::{extract, Failure};
use anyhow::Result;

const RUNS_TO_CHECK: usize = 10;
const LOGS_TO_CHECK: usize = 4;

pub struct Candidates {
    pub on_base: bool,
    pub base_branch: String,
    /// Newest first; excludes the run itself.
    pub base: Vec<Run>,
    pub others: Vec<Run>,
}

/// Fork PRs often come from a fork's own `main`, so the branch name alone is not enough.
fn really_on(run: &Run, repo: &str, branch: &str) -> bool {
    run.head_branch.as_deref() == Some(branch)
        && !run.event.starts_with("pull_request")
        && run.head_repository.as_ref().is_some_and(|r| r.full_name.eq_ignore_ascii_case(repo))
}

/// `cutoff`: ignore anything that changed later, so a benchmark cannot see the future.
pub fn candidates(src: &dyn Source, repo: &str, run: &Run, cutoff: Option<&str>) -> Result<Candidates> {
    let base_branch = match run.pull_requests.first() {
        Some(pr) => pr.base.name.clone(),
        None => src.default_branch()?,
    };
    let usable = |r: &Run| {
        r.id != run.id
            && r.created_at <= run.created_at
            && r.status.as_deref() == Some("completed")
            && cutoff.is_none_or(|c| r.updated_at.as_str() <= c)
    };
    let query = RunQuery { workflow_id: Some(run.workflow_id), created_before: Some(run.created_at.clone()), ..Default::default() };
    let mut base = src.runs(&RunQuery { branch: Some(base_branch.clone()), ..query.clone() })?;
    base.retain(|r| usable(r) && really_on(r, repo, &base_branch));
    let mut others = src.runs(&query)?;
    others.retain(|r| usable(r) && !really_on(r, repo, &base_branch));
    Ok(Candidates { on_base: really_on(run, repo, &base_branch), base_branch, base, others })
}

/// Matrix entries are part of the job name, so an exact match is required.
pub fn find_job<'a>(jobs: &'a [Job], name: &str) -> Option<&'a Job> {
    jobs.iter().find(|j| j.name == name)
}

fn same_branch(a: &Run, b: &Run) -> bool {
    a.head_branch == b.head_branch
        && a.head_repository.as_ref().map(|r| &r.full_name) == b.head_repository.as_ref().map(|r| &r.full_name)
}

/// Prefers the base branch, then this branch, then any other branch.
pub fn last_good(src: &dyn Source, c: &Candidates, run: &Run, job: &str) -> Result<Option<(Run, Job)>> {
    let (mine, rest): (Vec<_>, Vec<_>) = c.others.iter().partition(|r| same_branch(r, run));
    for group in [c.base.iter().collect::<Vec<_>>(), mine, rest] {
        for r in group.into_iter().take(RUNS_TO_CHECK) {
            if let Some(j) = find_job(&src.jobs(r.id, r.run_attempt.max(1))?, job).filter(|j| j.passed()) {
                return Ok(Some((r.clone(), j.clone())));
            }
        }
    }
    Ok(None)
}

#[derive(Debug, Default)]
pub struct Sightings {
    /// The newest base-branch result for this job was this same failure.
    pub base_broken: bool,
    /// The base branch had this failure, but has passed since.
    pub base_earlier: bool,
    /// Distinct unrelated branches, by other people, with this failure.
    pub unrelated: usize,
}

pub fn sightings(src: &dyn Source, c: &Candidates, run: &Run, job: &str, failure: &Failure) -> Result<Sightings> {
    let mut s = Sightings::default();
    if failure.signature.is_empty() {
        return Ok(s); // nothing specific to match
    }
    let matches = |j: &Job| -> Result<bool> { Ok(src.log(j.id)?.is_some_and(|l| extract(&l).same_as(failure))) };

    let (mut newest, mut logs) = (true, 0);
    for r in c.base.iter().take(RUNS_TO_CHECK) {
        let jobs = src.jobs(r.id, r.run_attempt.max(1))?;
        let Some(j) = find_job(&jobs, job).filter(|j| j.passed() || j.failed()) else { continue };
        if j.failed() && logs < LOGS_TO_CHECK {
            logs += 1;
            if matches(j)? {
                if newest {
                    s.base_broken = true;
                } else {
                    s.base_earlier = true;
                }
                break;
            }
        }
        newest = false;
    }

    let login = |r: &Run| r.actor.as_ref().map(|a| a.login.clone());
    let mut seen = vec![];
    for r in c.others.iter().filter(|r| r.conclusion.as_deref() == Some("failure")) {
        if seen.len() >= LOGS_TO_CHECK {
            break;
        }
        // Same author may mean a stacked branch that carries the same commits.
        if same_branch(r, run) || r.head_sha == run.head_sha || login(r).is_none() || login(r) == login(run) {
            continue;
        }
        let who = login(r);
        if seen.contains(&who) {
            continue;
        }
        seen.push(who);
        let jobs = src.jobs(r.id, r.run_attempt.max(1))?;
        if let Some(j) = find_job(&jobs, job).filter(|j| j.failed()) {
            if matches(j)? {
                s.unrelated += 1;
            }
        }
    }
    Ok(s)
}
