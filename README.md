# BIT-DI

**Behavioral Intelligence for Threat Detection and Investigation** — self-hosted, evidence-first, policy-governed defensive cybersecurity research system.

> **Status:** MVP vertical slice (`0.1.0`, local branch — under active development).  
> **Design Philosophy:** *Evidence Before Decisions. Authorization Before Actions. Verification Before Conclusions.*

## MVP Modules (Python 3.11+ stdlib + SQLite WAL)

- `M2` (`bitdi.assets`) — HMAC-signed authorized asset inventory (unsigned/observed assets are never auto-authorized).
- `M4` (`bitdi.identity`) — Auth log parser with username pseudonymization and secret redaction.
- `M5` (`bitdi.detection`) — Deterministic SSH brute-force detection with canonical deduplication.
- `M7` (`bitdi.guard`) — Fail-closed AI Security Guard with nonce-framed untrusted boundaries and EN/MR/HI prompt-injection screening.
- `M10` (`bitdi.evidence`) — Content-addressed SHA-256 blobs and hash-chained evidence records.
- `M11/Verifier` (`bitdi.verifier`) — DAG acyclicity check and independent deterministic evidence verification.
- `M14` (`bitdi.governance`) — Fail-closed L1/L2/L3 policy engine, approvals, kill switch, and hash-chained audit log.

## Quickstart

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m bitdi.cli demo --workdir /tmp/bitdi-demo
```

## License

AGPL-3.0-or-later (see repository history).