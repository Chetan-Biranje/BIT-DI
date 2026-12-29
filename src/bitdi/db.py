"""SQLite WAL dual-graph, evidence, governance, and audit schema for BIT-DI."""

from __future__ import annotations

from pathlib import Path
import sqlite3

SCHEMA_SQL = """
-- Graph A: Asset & Security Posture Graph
CREATE TABLE IF NOT EXISTS assets (
    id TEXT PRIMARY KEY,
    env_id TEXT NOT NULL,
    asset_type TEXT NOT NULL,
    name TEXT NOT NULL,
    canonical_key TEXT NOT NULL UNIQUE,
    criticality TEXT NOT NULL DEFAULT 'medium',
    owner TEXT,
    authorized_bool INTEGER NOT NULL DEFAULT 0 CHECK (authorized_bool IN (0, 1)),
    trust_tier TEXT NOT NULL,
    schema_version INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS asset_edges (
    id TEXT PRIMARY KEY,
    src_asset_id TEXT NOT NULL REFERENCES assets(id),
    dst_asset_id TEXT NOT NULL REFERENCES assets(id),
    edge_type TEXT NOT NULL,
    provenance_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

-- Graph B: Threat Investigation & Evidence Graph
CREATE TABLE IF NOT EXISTS graph_nodes (
    id TEXT PRIMARY KEY,
    node_type TEXT NOT NULL,
    trust_tier TEXT NOT NULL,
    verification_state TEXT NOT NULL DEFAULT 'draft',
    payload_json TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    ingested_at TEXT NOT NULL,
    schema_version INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS graph_edges (
    id TEXT PRIMARY KEY,
    src_node_id TEXT NOT NULL REFERENCES graph_nodes(id),
    dst_node_id TEXT NOT NULL REFERENCES graph_nodes(id),
    edge_type TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(src_node_id, dst_node_id, edge_type)
);

-- One-way immutable anchor linking Graph B nodes to Graph A assets
CREATE TABLE IF NOT EXISTS graph_anchors (
    b_node_id TEXT NOT NULL REFERENCES graph_nodes(id),
    a_asset_id TEXT NOT NULL REFERENCES assets(id),
    anchor_ts TEXT NOT NULL,
    posture_version INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (b_node_id, a_asset_id)
);

-- M10: Content-addressed evidence blobs & hash-chained records
CREATE TABLE IF NOT EXISTS evidence_blobs (
    sha256 TEXT PRIMARY KEY,
    size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
    storage_path TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_records (
    id TEXT PRIMARY KEY,
    sha256 TEXT NOT NULL REFERENCES evidence_blobs(sha256),
    source_module TEXT NOT NULL,
    collector_id TEXT NOT NULL,
    trust_tier TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    ingested_at TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    prev_chain_hash TEXT NOT NULL,
    chain_hash TEXT NOT NULL
);

-- M4: Identity Intelligence
CREATE TABLE IF NOT EXISTS auth_events (
    id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL REFERENCES assets(id),
    principal_hash TEXT NOT NULL,
    action TEXT NOT NULL,
    result TEXT NOT NULL,
    src_ip TEXT,
    risk_flags_json TEXT NOT NULL,
    evidence_id TEXT NOT NULL REFERENCES evidence_records(id),
    observed_at TEXT NOT NULL,
    ingested_at TEXT NOT NULL
);

-- M5: Threat Detection Engine
CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY,
    rule_id TEXT NOT NULL,
    dedup_key TEXT NOT NULL UNIQUE,
    asset_id TEXT NOT NULL REFERENCES assets(id),
    src_ip TEXT,
    confidence REAL NOT NULL,
    severity_hint TEXT NOT NULL,
    evidence_ids_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    created_at TEXT NOT NULL
);

-- M7: AI Security Guard
CREATE TABLE IF NOT EXISTS guard_decisions (
    id TEXT PRIMARY KEY,
    ts_utc TEXT NOT NULL,
    caller_agent TEXT NOT NULL,
    action_type TEXT NOT NULL,
    provenance TEXT NOT NULL,
    verdict TEXT NOT NULL,
    risk_score REAL NOT NULL,
    reasons_json TEXT NOT NULL,
    nonce TEXT
);

-- M14: Governance Controller (audit chain, approvals, kill switch)
CREATE TABLE IF NOT EXISTS audit_log (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_utc TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    level TEXT NOT NULL,
    decision TEXT NOT NULL,
    reason TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    action_digest TEXT NOT NULL,
    approver TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used INTEGER NOT NULL DEFAULT 0 CHECK (used IN (0, 1))
);

CREATE TABLE IF NOT EXISTS kill_switch (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    active INTEGER NOT NULL DEFAULT 0 CHECK (active IN (0, 1)),
    reason TEXT NOT NULL DEFAULT '',
    updated_by TEXT NOT NULL DEFAULT 'system',
    updated_at TEXT NOT NULL
);

-- M9: Risk Intelligence
CREATE TABLE IF NOT EXISTS risk_scores (
    id TEXT PRIMARY KEY,
    target_node_id TEXT NOT NULL,
    score REAL NOT NULL CHECK (score >= 0.0 AND score <= 100.0),
    band TEXT NOT NULL,
    factors_json TEXT NOT NULL,
    formula_version TEXT NOT NULL,
    ts_utc TEXT NOT NULL
);
"""


class BitdiDB:
    """Thin SQLite WAL wrapper for BIT-DI state."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path))
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.execute("PRAGMA foreign_keys=ON;")

    def init_schema(self) -> None:
        self.conn.executescript(SCHEMA_SQL)
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()
