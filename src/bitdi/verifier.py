"""Independent Verification Service — DAG acyclicity and deterministic evidence verification."""

from __future__ import annotations

from dataclasses import dataclass
import uuid

from bitdi.db import BitdiDB
from bitdi.evidence import EvidenceStore, EvidenceTamperError
from bitdi.models import TrustTier, utc_now_iso

ACYCLIC_EDGE_TYPES = frozenset({"derived_from", "supports"})


@dataclass(frozen=True)
class VerificationResult:
    status: str  # pass | fail
    reasons: list[str]


class IndependentVerifier:
    """Deterministic verifier isolated from Investigator LLM context."""

    def __init__(self, db: BitdiDB, evidence: EvidenceStore) -> None:
        self.db = db
        self.evidence = evidence

    def _creates_cycle(self, src_node: str, dst_node: str) -> bool:
        if src_node == dst_node:
            return True
        # Check if src_node is reachable starting from dst_node along acyclic edges
        visited: set[str] = set()
        stack = [dst_node]
        placeholders = ",".join("?" for _ in ACYCLIC_EDGE_TYPES)
        while stack:
            cur = stack.pop()
            if cur == src_node:
                return True
            if cur in visited:
                continue
            visited.add(cur)
            rows = self.db.conn.execute(
                f"SELECT dst_node_id FROM graph_edges WHERE src_node_id = ? AND edge_type IN ({placeholders})",
                (cur, *ACYCLIC_EDGE_TYPES),
            ).fetchall()
            for r in rows:
                if r["dst_node_id"] not in visited:
                    stack.append(r["dst_node_id"])
        return False

    def add_edge_checked(self, src_node: str, dst_node: str, edge_type: str) -> str:
        """Insert a Graph B edge, rejecting cycles on derived_from/supports edges."""
        if edge_type in ACYCLIC_EDGE_TYPES and self._creates_cycle(src_node, dst_node):
            raise ValueError(f"Cycle rejected in Graph B for edge {src_node} --{edge_type}--> {dst_node}")
        edge_id = str(uuid.uuid4())
        self.db.conn.execute(
            """
            INSERT INTO graph_edges (id, src_node_id, dst_node_id, edge_type, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (edge_id, src_node, dst_node, edge_type, utc_now_iso()),
        )
        self.db.conn.commit()
        return edge_id

    def verify_finding(self, finding_node_id: str, cited_evidence_ids: list[str]) -> VerificationResult:
        """Verify finding node exists and every cited evidence record passes integrity & trust checks."""
        reasons: list[str] = []
        node = self.db.conn.execute(
            "SELECT id FROM graph_nodes WHERE id = ?",
            (finding_node_id,),
        ).fetchone()
        if node is None:
            return VerificationResult("fail", [f"finding_node_not_found:{finding_node_id}"])

        if not cited_evidence_ids:
            return VerificationResult("fail", ["no_evidence_cited"])

        has_non_ai_evidence = False
        for eid in cited_evidence_ids:
            row = self.db.conn.execute(
                "SELECT id, trust_tier FROM evidence_records WHERE id = ?",
                (eid,),
            ).fetchone()
            if row is None:
                reasons.append(f"evidence_not_found:{eid}")
                continue
            try:
                self.evidence.get_verified_blob(eid)
            except EvidenceTamperError as exc:
                reasons.append(f"evidence_integrity_failed:{eid}:{exc}")
                continue
            if row["trust_tier"] != TrustTier.AI_GENERATED.value:
                has_non_ai_evidence = True

        if not has_non_ai_evidence:
            reasons.append("primary_evidence_cannot_be_ai_generated_only")

        status = "pass" if not reasons else "fail"
        new_state = "verified" if status == "pass" else "rejected"
        self.db.conn.execute(
            "UPDATE graph_nodes SET verification_state = ? WHERE id = ?",
            (new_state, finding_node_id),
        )
        self.db.conn.commit()
        return VerificationResult(status=status, reasons=reasons)
