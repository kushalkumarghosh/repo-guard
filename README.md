# repo-guard
Read-only scanner for the injected-loader malware (hidden `init`/`initiate`/`api.js` files, code hidden
after long whitespace padding, `node init &&` hooks, auto-run `.vscode` tasks, fake assets).
- `.github/workflows/scan.yml`: reusable workflow, called by each repo's `malware-scan.yml`, pinned to a commit.
- `scan-all.sh`: full scan of every repo and branch, run daily by the private `repo-guard-watch` repo.
It never installs, builds or runs the code it scans.
