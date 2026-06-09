# Security policy

purpleloop is a personal detection-engineering lab, not a production service. There is no
hosted deployment to attack. If you find a security issue in this code, though (for example
a way the scenario loader could run attacker-controlled input, or a CI workflow that could
leak a token), please report it privately rather than opening a public issue.

## Reporting

Use GitHub's private vulnerability reporting (the **Report a vulnerability** button under the
Security tab) or email hess.jacobr@gmail.com. I aim to respond within a few days.

## Design notes

- The scenario loader treats every `scenario.yaml` as untrusted input. ATT&CK ids, atomic
  test ids, index names, and detection names are validated against strict patterns, and
  detection and fixture paths are contained within the repository. A malicious manifest
  cannot traverse the filesystem, inject a shell command into the emulation step (the
  atomic id reaches `pwsh`), or inject a config key into the generated Splunk app (the
  detection name and title reach `savedsearches.conf`).
- Subprocess calls pass argument lists with no shell.
- TLS verification to Splunk is off by default for the lab's self-signed localhost cert and
  is turned on with `PL_SPLUNK_VERIFY=true` for a real, trusted endpoint.
- Credentials in this repo (the all-zero HEC token, the dev Splunk password) configure an
  ephemeral local or CI Splunk only. They are not secrets.

## How this repo is checked

- Third-party GitHub Actions are pinned to commit SHAs; checkouts set
  `persist-credentials: false`; workflow permissions are read-only.
- The Splunk image that runs in CI and the victim base image are pinned by digest.
- Dependencies are locked (`uv.lock`) and scanned with `pip-audit`; Dependabot proposes
  updates weekly. One advisory is accepted and tracked: CVE-2025-69872 in `diskcache`
  (pulled transitively by pySigma) has no fixed version. pySigma only converts the repo's
  own Sigma rules to SPL, so no untrusted input reaches diskcache. The ignore is removed
  when a fix is published.
- The source is scanned with `bandit` (no blanket skips).
- The workflows are audited with `zizmor` (online checks enabled) and the git history with
  `gitleaks`.
- Every push replays all scenarios against a real Splunk and gates on the result.
