# Changelog

All notable changes to **BIT-DI** are documented in this file.

## [0.1.0] - 2026-12-27

### Added
- **Architecture & Research Spec v2.0** (`docs/ARCHITECTURE_SPEC_v2.0.md`) covering 14 defensive modules, dual-graph schema, zero-trust agent model, STRIDE/ATLAS/OWASP LLM threat model, H1–H5 hypotheses, 17 evaluation metrics, and Phase 0–7 roadmap.
- **SQLite WAL Dual-Graph Schema** (`bitdi.db`, `bitdi.models`) with Graph A (`assets`, `asset_edges`), Graph B (`graph_nodes`, `graph_edges`), and one-way `graph_anchors`.
- **M10 Evidence Intelligence** (`bitdi.evidence`): content-addressed SHA-256 blobs and hash-chained evidence records with tamper detection.
- **M2 Asset Intelligence** (`bitdi.assets`): HMAC-SHA256 operator-signed authorized inventory separated from unverified observed assets.
- **M7 AI Security Guard** (`bitdi.guard`): fail-closed inline guard with non-disableable nonce framing, secret redaction, multilingual (EN/MR/HI) prompt-injection heuristics, and tool allowlisting.
- **M14 Governance Controller** (`bitdi.governance`): fail-closed L1/L2/L3 policy engine, single-use digest-bound approvals, emergency kill switch, and hash-chained audit log.
- **M4 Identity & M5 Detection** (`bitdi.identity`, `bitdi.detection`): pseudonymized SSH auth log parser and deterministic deduplicated brute-force detector.
- **Independent Verifier & CLI** (`bitdi.verifier`, `bitdi.cli`): DAG cycle rejection, deterministic evidence verification, and `init` / `verify-chain` / `demo` subcommands.
- **Open-Source Community Files:** `LICENSE` (AGPL-3.0), `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, `SUPPORT.md`, `CITATION.cff`, `CODEOWNERS`, `.github/FUNDING.yml`, `.github/ISSUE_TEMPLATE/`, `.github/pull_request_template.md`, `.github/workflows/ci.yml`, `.gitignore`.
- **M9 Risk Intelligence** (`bitdi.risk`): deterministic, monotonic risk scoring with SQLite `risk_scores` persistence, wired into `demo`.
- **Model-Agnostic LLM Adapter** (`bitdi.llm`): thin stdlib OpenAI-compatible client (supports local Ollama) with SSRF/metadata blocking and `prompt_sha256` tracking.
- **H2 Benchmark Harness** (`bitdi.benchmark`, `data/synthetic_h2_dataset.json`): reproducible synthetic evaluation (`Verifier ON vs. OFF` + `M7` multilingual screening) with Wilson 95% confidence intervals, exposed via `bitdi.cli benchmark`.
