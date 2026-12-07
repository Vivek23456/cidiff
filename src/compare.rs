//! What differs between the failed run and the last good one.
use std::collections::{BTreeMap, BTreeSet};

pub fn env_changes(good: &BTreeMap<String, String>, bad: &BTreeMap<String, String>) -> Vec<String> {
    bad.iter()
        .filter_map(|(k, new)| good.get(k).filter(|old| *old != new).map(|old| format!("{k} {old} -> {new}")))
        .collect()
}

fn base_name(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// Changed files that the error mentions. Bare names count only if unlikely to be shared.
pub fn blamed<'a>(changed: &'a [String], mentioned: &BTreeSet<String>) -> Vec<&'a str> {
    const COMMON: &[&str] = &[
        "mod.rs", "lib.rs", "main.rs", "index.js", "index.ts", "index.tsx", "__init__.py", "main.go", "setup.py",
        "package.json", "Cargo.toml", "conftest.py", "utils.py", "README.md",
    ];
    changed
        .iter()
        .filter(|file| {
            mentioned.iter().any(|m| {
                if m == *file {
                    return true;
                }
                if m.contains('/') {
                    // Relative to a package directory, or absolute with a prefix.
                    file.ends_with(&format!("/{m}")) || (file.contains('/') && m.ends_with(&format!("/{file}")))
                } else {
                    base_name(file) == m && !COMMON.contains(&m.as_str())
                }
            })
        })
        .map(String::as_str)
        .collect()
}

pub fn is_dependency_file(p: &str) -> bool {
    matches!(
        base_name(p),
        "Cargo.lock" | "Cargo.toml" | "package.json" | "package-lock.json" | "yarn.lock" | "pnpm-lock.yaml" | "go.mod"
            | "go.sum" | "poetry.lock" | "pyproject.toml" | "uv.lock" | "Gemfile" | "Gemfile.lock" | "pom.xml"
            | "build.gradle" | "composer.lock"
    ) || (base_name(p).starts_with("requirements") && p.ends_with(".txt"))
}

pub fn is_doc(p: &str) -> bool {
    p.ends_with(".md") || p.ends_with(".rst") || p.starts_with("docs/") || base_name(p).starts_with("LICENSE")
}
