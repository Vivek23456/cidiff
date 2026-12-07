//! Log redaction, normalization and error extraction. Log text is untrusted.
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

macro_rules! re {
    ($name:ident, $pat:expr) => {
        static $name: LazyLock<Regex> = LazyLock::new(|| Regex::new($pat).unwrap());
    };
}

re!(PEM, r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\z)");
re!(TOKEN, r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}|A[KS]IA[A-Z0-9]{16}|xox[a-z]-[\w-]{10,}|sk-[\w-]{20,}|npm_[A-Za-z0-9]{30,}|eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*)");
re!(URL_CREDS, r"(://)[^/\s:@]*:[^/\s@]+@");
re!(AUTH, r"(?i)\b(bearer|basic)\s+[A-Za-z0-9+/_.=~-]{8,}");
re!(ASSIGNED, r#"(?i)([\w-]*(?:password|passwd|secret|token|api[_-]?key|access[_-]?key)[\w-]*["']?\s*[=:]\s*)("[^"\n]+"|'[^'\n]+'|[^\s"',;]+)"#);

/// Best effort. GitHub already masks secrets it knows about.
pub fn redact(s: &str) -> String {
    let s = PEM.replace_all(s, "[REDACTED]");
    let s = TOKEN.replace_all(&s, "[REDACTED]");
    let s = URL_CREDS.replace_all(&s, "$1[REDACTED]@");
    let s = AUTH.replace_all(&s, "$1 [REDACTED]");
    ASSIGNED.replace_all(&s, "$1[REDACTED]").into_owned()
}

re!(ANSI, r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)");
re!(STAMP, r"^\x{feff}?\d{4}-\d\d-\d\dT[\d:.]+Z ?");

/// Removes terminal control sequences, so a log cannot manipulate the user's terminal.
pub fn sanitize(s: &str) -> String {
    ANSI.replace_all(s, "").chars().filter(|c| !c.is_control()).collect()
}

fn clean(line: &str) -> String {
    sanitize(&STAMP.replace(line, "")).trim().to_string()
}

re!(WORKDIR, r"(?:/home/runner/work|/Users/runner/work|/__w|[A-Z]:\\a)[/\\][^/\\\s]+[/\\][^/\\\s]+[/\\]");
re!(UUID, r"\b[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\b");
re!(HEX, r"\b(?:0x[0-9a-fA-F]+|[0-9a-f]{7,64})\b");
re!(TMP, r"/tmp/[^\s:'\x22]+");
re!(NUM, r"\b\d+(?:\.\d+)*(?:ms|s|m|h)?\b");
re!(SPACE, r"\s+");

pub fn normalize(line: &str) -> String {
    let s = WORKDIR.replace_all(line, "");
    let s = TMP.replace_all(&s, "<tmp>");
    let s = UUID.replace_all(&s, "<id>");
    // NUM runs after HEX; a run of 7+ digits becomes <id> either way.
    let s = HEX.replace_all(&s, "<id>");
    let s = NUM.replace_all(&s, "<n>");
    SPACE.replace_all(s.trim(), " ").to_lowercase()
}

re!(ERRORISH, r"(?i)\b(?:errors?|err!|failed|failure|fails?|panicked|exception|fatal|assert\w*|cannot|can't|unable to|undefined|not found|no such file|timed out|timeout|segmentation fault|killed|denied|no space left|could not|traceback|lost communication|connection reset|shutdown signal)\b|error\[|\w(?:Error|Exception)\b|✗|✖|✕");
re!(BENIGN, r"(?i)\b(?:0|no) (?:errors?|failed|failures?|fail)\b|(?:errors?|failed|failures?)[:=]\s*0\b|if-no-files-found|fail-fast|continue-on-error|fail_ci_if_error|\.\.\. ok$|^\s*(?:warning|warn)\b|##\[(?:warning|debug|group|endgroup)\]");
// True but uninformative: two unrelated failures can share these.
re!(GENERIC, r"(?i)process completed with exit code|^error: test failed, to rerun|could not compile .* due to|^make(?:\[\d+\])?: \*\*\*|npm err! (?:code|errno|a complete log|lifecycle)|npm error (?:code|errno|a complete log|lifecycle|command|path)|^test result: failed|^failed \(|^failures:?$|^(?:fail|failed|error|errors)[.!:]?$|command failed with exit code|the operation was canceled|^traceback \(most recent|=+ .*(?:failed|failures|errors).* =+|elifecycle|aborting due to|^tests?:? +\d+ failed|returned a non-zero|the process '.*' failed with exit code|subprocess-exited-with-error");
re!(PATHLIKE, r"(?:[A-Za-z0-9_.@+-]+[/\\])*[A-Za-z0-9_@+-][A-Za-z0-9_.@+-]*\.[A-Za-z][A-Za-z0-9]{0,9}\b");
// Only failures that a code change rarely causes. Excludes 404 and "connection refused".
re!(INFRA, r"(?i)connection reset by peer|econnreset|etimedout|eai_again|temporary failure in name resolution|could not resolve host|tls handshake timeout|\b(?:http|status(?: code)?|error):? ?(?:429|50[234])\b|\b50[234] (?:bad gateway|service unavailable|gateway time-?out)|too many requests|toomanyrequests|rate limit exceeded|failed to download action|service unavailable");
re!(RUNNER, r"(?i)lost communication with the server|runner has received a shutdown signal|no space left on device|runner .{0,40}did not (?:connect|respond)|hosted runner encountered an error");

#[derive(Debug, Default, Clone)]
pub struct Failure {
    /// Readable error lines, earliest first.
    pub lines: Vec<String>,
    /// Normalized lines specific enough to compare across runs.
    pub signature: BTreeSet<String>,
    /// Files mentioned at or near an error.
    pub paths: BTreeSet<String>,
    pub network: Option<String>,
    pub runner: Option<String>,
}

impl Failure {
    /// Same failure, allowing for small differences in output.
    pub fn same_as(&self, other: &Failure) -> bool {
        let shared = self.signature.intersection(&other.signature).count();
        let all = self.signature.union(&other.signature).count();
        shared > 0 && shared * 10 >= all * 6
    }
}

const MAX_LINES: usize = 15;
const WINDOW: usize = 400;

pub fn extract(log: &str) -> Failure {
    let lines: Vec<String> = log.lines().map(clean).collect();
    // The first step failure ends the window; later steps are cleanup.
    let end = lines
        .iter()
        .position(|l| l.starts_with("##[error]") && l.contains("rocess completed with exit code"))
        .or_else(|| lines.iter().rposition(|l| l.starts_with("##[error]")))
        .map_or(lines.len(), |i| i + 1);
    let floor = end.saturating_sub(WINDOW);
    let start = lines[floor..end].iter().rposition(|l| l.starts_with("##[group]Run ")).map_or(floor, |i| floor + i);

    // Skip the echoed script and environment, which end at ##[endgroup].
    let start = match lines[start..end].iter().position(|l| l == "##[endgroup]") {
        Some(i) if lines[start].starts_with("##[group]Run ") => start + i + 1,
        _ => start,
    };

    let mut f = Failure::default();
    for (i, line) in lines[start..end].iter().enumerate() {
        let i = start + i;
        if !line.starts_with("##[error]") && (!ERRORISH.is_match(line) || BENIGN.is_match(line)) {
            continue;
        }
        let text: String = line.trim_start_matches("##[error]").chars().take(300).collect();
        for near in &lines[i..(i + 4).min(end)] {
            let near = WORKDIR.replace_all(near, "");
            f.paths.extend(PATHLIKE.find_iter(&near).map(|m| m.as_str().replace('\\', "/").trim_start_matches("./").to_string()));
        }
        if f.network.is_none() && INFRA.is_match(&text) {
            f.network = Some(text.clone());
        }
        if f.runner.is_none() && RUNNER.is_match(&text) {
            f.runner = Some(text.clone());
        }
        if !GENERIC.is_match(&text) && f.lines.len() < MAX_LINES {
            let n = normalize(&text);
            if n.chars().filter(|c| c.is_alphabetic()).count() >= 8 && f.signature.insert(n) {
                f.lines.push(text);
            }
        }
    }
    f
}

re!(IMAGE, r"^(?:Image|Image Version|Version|Runner Image): *(\S+)$");
re!(RUNNER_VERSION, r"^Current runner version: '([^']+)'");
re!(ACTION, r"^Download action repository '([^'@]+)@[^']*' \(SHA:([0-9a-f]{7})");
re!(TOOL, r"^(rustc|cargo|node|npm|go version|Python|clang version|gcc|java|ruby|docker version)[ :]+v?(?:go)?(\d+\.\d+[\w.+-]*)");

/// Tool and runner versions that the log reports.
pub fn environment(log: &str) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    let mut in_image = false;
    for line in log.lines().map(clean) {
        if line.starts_with("##[group]") {
            in_image = line.contains("Runner Image") || line.contains("VM Image") || line.contains("Virtual Environment");
        }
        if let (true, Some(c)) = (in_image, IMAGE.captures(&line)) {
            let key = if line.starts_with("Image:") { "runner image" } else { "runner image version" };
            env.entry(key.into()).or_insert(c[1].to_string());
        } else if let Some(c) = RUNNER_VERSION.captures(&line) {
            env.insert("runner agent".into(), c[1].into());
        } else if let Some(c) = ACTION.captures(&line) {
            env.insert(format!("action {}", &c[1]), c[2].into());
        } else if let Some(c) = TOOL.captures(&line) {
            env.entry(c[1].to_string()).or_insert(c[2].to_string());
        }
    }
    env
}
