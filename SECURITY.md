# Security Policy

## Project status

PHYLON SIEM is an early-stage security engineering project. It is intended for local development, controlled testing, and learning. It is not currently represented as production-hardened software.

Do not expose an installation to the public internet or use it as the sole security-monitoring control for a production environment.

## Reporting a vulnerability

Please do not publish exploit details, credentials, personal data, or sensitive logs in a public issue.

If GitHub private vulnerability reporting is enabled for this repository, use the repository's **Security → Advisories** workflow to report a suspected vulnerability privately. If that option is unavailable, contact the maintainer through the contact route on the GitHub profile and request a private channel before sharing technical details.

Please include, where safe:
- A concise description of the affected component.
- The impact and realistic attack prerequisites.
- Reproduction steps using a local, non-production test environment.
- Relevant versions, logs, or proof-of-concept material with secrets and personal data removed.

Please allow reasonable time for investigation and remediation before public disclosure.

## Scope and safe testing

- Test only systems and data you own or are explicitly authorized to assess.
- Do not access, modify, or exfiltrate another person's data.
- Do not include live credentials, tokens, private keys, or real personal information in reports.
- Reports about third-party dependencies should identify the dependency and affected version.

## Security limitations

Current controls and documented limitations are described in [the threat model](docs/threat-model.md) and [the main README](README.md). Hashes stored alongside records in the same database are not an independent tamper-proof trust anchor. A privileged host compromise may undermine local controls.
