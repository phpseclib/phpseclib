# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 1.0.x   | :white_check_mark: |
| 2.0.x   | :white_check_mark: |
| 3.0.x   | :white_check_mark: |
| 4.0.x   | :white_check_mark: |

## Reporting a Vulnerability

To report a security vulnerability, please use [GitHub's private vulnerability reporting](https://github.com/phpseclib/phpseclib/security/advisories/new). Your report becomes a draft security advisory, which may be published as you wrote it once the vulnerability is fixed.

If you can't use GitHub, you can use the [Tidelift security contact](https://tidelift.com/security) instead.

### One vulnerability per report

If you've found several vulnerabilities, report each one separately, even if they're in the same class or you found them the same way. Each one is fixed, published and, where it qualifies, assigned a CVE on its own, and a report that bundles several can't be accepted for some of them and declined for the rest. Reports that cover more than one vulnerability may be closed with a request to split them up.

### What a report needs

- A proof of concept that reproduces against the latest code of a supported branch: the branch's latest commit in git, not just its latest release. Reports about issues that are already fixed there may be closed without further investigation.
- What an attacker gains, and under what conditions. Behavior that only occurs with input the application already trusts usually isn't a vulnerability.

### What to expect

phpseclib is maintained mostly by one person. Some of that work has been paid for by grants, and may be again, but grants are narrowly scoped and don't cover handling vulnerability reports. Every report is read and triaged by that one person on their own time, where it competes with any grant-funded work, and an open report is hard to set aside even when it isn't being worked on. Please keep that in mind when reporting.
