# Contributing to PHYLON SIEM

Thank you for your interest in PHYLON SIEM.

PHYLON is an early-stage, independently developed defensive security project. Contributions should improve correctness, security, maintainability, documentation, or usability without overstating the system's capabilities.

## Before opening a change

1. Read the [README](README.md), [architecture](docs/architecture.md), [data flow](docs/data-flow.md), and [threat model](docs/threat-model.md).
2. Check existing issues and discussions to avoid duplicating work.
3. For substantial changes, open an issue first to discuss scope and design.
4. Keep changes focused and explain the security or operational impact.

## Development expectations

- Preserve least-privilege defaults and explicit authorization boundaries.
- Validate untrusted input at system boundaries.
- Avoid logging secrets, bearer tokens, or unnecessary personal data.
- Keep evidence handling, audit behaviour, and database migrations explicit and testable.
- Do not introduce network exposure, background execution, or external integrations without documenting their security implications.
- Keep optional integrations optional; the core SIEM should not depend on a particular third-party platform.
- Update documentation when behaviour, configuration, limitations, or threat assumptions change.

## Validation

Run the backend test suite from the repository root:

```bash
.venv/bin/python -m pytest -q
```

For frontend changes, run the checks defined by the package scripts from `frontend/` (for example, install from the committed lockfile, then run the build and lint scripts).

Include the commands you ran and their outcomes in your pull request. If a check could not be run, say so clearly.

## Pull request checklist

- [ ] The change has a clear, limited purpose.
- [ ] Tests cover changed behaviour where practical.
- [ ] Security and privacy implications are documented.
- [ ] Documentation and examples match the implementation.
- [ ] No credentials, private data, local databases, or generated secrets are included.
- [ ] Limitations and unimplemented follow-up work are stated honestly.

## Responsible security research

Only test PHYLON and connected systems in environments you own or have explicit permission to assess. Follow the process in [SECURITY.md](SECURITY.md) when reporting vulnerabilities.
