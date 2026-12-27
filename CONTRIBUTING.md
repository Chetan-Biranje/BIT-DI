# Contributing to BIT-DI

Thank you for your interest in contributing to **BIT-DI (Behavioral Intelligence for Threat Detection and Investigation)**!

## Scope & Defensive Ethics

BIT-DI is strictly a **defensive** cybersecurity research project. Contributions must follow these rules:
- Use only synthetic data, publicly available defensive datasets, or authorized isolated lab environments.
- Do **not** contribute offensive exploitation code, credential theft, malware, evasion, or unauthorized scanning workflows.
- Never commit secrets, API keys, tokens, or unredacted personal/production log data.

## Development Setup

Python 3.11 or later is required. The MVP has **no third-party runtime dependencies**.

```sh
git clone https://github.com/Chetan-Biranje/BIT-DI.git
cd BIT-DI
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m bitdi.cli demo --workdir /tmp/bitdi-demo
```

## Making a Contribution

1. Fork the repository and create a descriptive feature branch (`feat/...`, `fix/...`, `docs/...`, `research/...`).
2. Write or update unit tests before changing behavior (TDD preferred).
3. Keep security-critical checks (authorization, hashing, verification, policy enforcement) deterministic and fail-closed.
4. Run the full test suite and include the exact command output in your pull request description.
5. Clearly distinguish **Verified**, **Proposed**, **Planned**, **Implemented**, and **Tested** claims in documentation and PRs.

## Licensing

By contributing, you agree that your contributions will be licensed under **GNU AGPL-3.0-or-later** (`LICENSE`).
