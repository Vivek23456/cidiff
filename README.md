# cidiff

**Did my change break CI?** Compares a failed GitHub Actions run with the last good one and explains who is likely to blame.

> Prototype. Accuracy on real failures has not been measured yet.

## Use
```sh
export GITHUB_TOKEN=...   # or `gh auth login`; GitHub requires sign-in to download logs
cargo run --release -- https://github.com/owner/repo/actions/runs/123
```
Add `--json` for machine-readable output. Exit code 0 means analyzed; 2 means it could not analyze the run.

Verdicts: your change, environment, flaky, or **not sure**, which it prefers over guessing.

It is read-only. Logs are redacted (best effort) and cached in `~/.cache/cidiff`, readable only by you.

## Benchmark
```sh
cargo run --release --bin bench -- collect               # writes bench/labels.csv
# review each row and fill in `label`: your_change, environment, flaky or ambiguous
cargo run --release --bin bench -- score                 # tuning set: adjust rules here
cargo run --release --bin bench -- score --split heldout # run once, at the end
```
`suggested` is only a hint from later results; the engine never sees those. Continue the project only if, on held-out cases, at least 90% of "not your change" verdicts are right, at least 40% of cases get a verdict, and it beats pasting the log into an AI.

Apache-2.0
