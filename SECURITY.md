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
  test ids, and index names are validated against strict patterns, and detection and fixture
  paths are contained within the repository, so a malicious manifest cannot traverse the
  filesystem or inject a shell command into the emulation step.
- Credentials in this repo (the all-zero HEC token, the dev Splunk password) configure an
  ephemeral local or CI Splunk only. They are not secrets.

## How this repo is checked

- Third-party GitHub Actions are pinned to commit SHAs.
- Dependencies are locked (`uv.lock`) and scanned with `pip-audit`.
- The source is scanned with `bandit`.
- The workflows are audited with `zizmor` and the git history with `gitleaks`.
- Every push replays all scenarios against a real Splunk and gates on the result.
