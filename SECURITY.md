# Security policy

## Reporting a vulnerability in this project

Do not open a public issue for a vulnerability. Use GitHub's private vulnerability reporting: open the **Security** tab of the repository and choose **Report a vulnerability**.

Please include:

- the affected component (for example `apps/dashboard-api`, `modules/dast`) and version or commit,
- the steps to reproduce it and what an attacker gains,
- whether it touches the sandbox boundary (DAST isolation, quarantine, attestation), because those reports are handled first.

Do not send real malware samples. Describe the behavior or share a harmless reproduction instead.

## What is in scope

This policy covers the software in this repository. Malicious packages that the pipeline finds are reported to the package registries and to the OpenSSF malicious-packages database, and published in the [report repository](https://github.com/smiling-hyena/malicious-package-reports). If you believe a published report is wrong, follow "Wrong report?" there.

## Supported versions

Only the latest commit on `main` is supported.
