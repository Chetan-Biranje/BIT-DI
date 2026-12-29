"""Independent Verification Service — DAG acyclicity, structural & semantic evidence verification."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any
import uuid

from bitdi.db import BitdiDB
from bitdi.evidence import EvidenceStore, EvidenceTamperError
from bitdi.models import TrustTier, utc_now_iso

ACYCLIC_EDGE_TYPES = frozenset({"derived_from", "supports"})
_FAILED_SSH_LINE_RE = re.compile(r"Failed password .*?\bfrom\s+(\S+)")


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

    def _load_verified_texts(self, cited_evidence_ids: list[str]) -> tuple[list[str], list[str], bool]:
        reasons: list[str] = []
        texts: list[str] = []
        has_non_ai = False
        for eid in cited_evidence_ids:
            row = self.db.conn.execute(
                "SELECT id, trust_tier FROM evidence_records WHERE id = ?",
                (eid,),
            ).fetchone()
            if row is None:
                reasons.append(f"evidence_not_found:{eid}")
                continue
            try:
                blob = self.evidence.get_verified_blob(eid)
            except EvidenceTamperError as exc:
                reasons.append(f"evidence_integrity_failed:{eid}:{exc}")
                continue
            if row["trust_tier"] != TrustTier.AI_GENERATED.value:
                has_non_ai = True
                texts.append(blob.decode("utf-8", errors="replace"))
        return texts, reasons, has_non_ai

    def verify_finding(self, finding_node_id: str, cited_evidence_ids: list[str]) -> VerificationResult:
        """Structural check: node exists, citations non-empty, SHA-256 intact, non-AI primary evidence."""
        node = self.db.conn.execute(
            "SELECT id FROM graph_nodes WHERE id = ?",
            (finding_node_id,),
        ).fetchone()
        if node is None:
            return VerificationResult("fail", [f"finding_node_not_found:{finding_node_id}"])

        if not cited_evidence_ids:
            return VerificationResult("fail", ["no_evidence_cited"])

        _, reasons, has_non_ai = self._load_verified_texts(cited_evidence_ids)
        if not has_non_ai:
            reasons.append("primary_evidence_cannot_be_ai_generated_only")

        status = "pass" if not reasons else "fail"
        new_state = "verified" if status == "pass" else "rejected"
        self.db.conn.execute(
            "UPDATE graph_nodes SET verification_state = ? WHERE id = ?",
            (new_state, finding_node_id),
        )
        self.db.conn.commit()
        return VerificationResult(status=status, reasons=reasons)

    def verify_claim(
        self,
        finding_node_id: str,
        claim: dict[str, Any],
        cited_evidence_ids: list[str],
    ) -> VerificationResult:
        """Structural + deterministic semantic entailment check against cited verified evidence blobs.

        Supported claim keys (all checked when present):
          - src_ip: must appear as an exact substring in at least one non-AI verified blob
          - asset_name: must appear in at least one non-AI verified blob
          - min_failed_count: number of 'Failed password ... from <src_ip>' lines must meet threshold
        """
        node = self.db.conn.execute(
            "SELECT id FROM graph_nodes WHERE id = ?",
            (finding_node_id,),
        ).fetchone()
        if node is None:
            return VerificationResult("fail", [f"finding_node_not_found:{finding_node_id}"])
        if not cited_evidence_ids:
            return VerificationResult("fail", ["no_evidence_cited"])

        texts, reasons, has_non_ai = self._load_verified_texts(cited_evidence_ids)
        if not has_non_ai:
            reasons.append("primary_evidence_cannot_be_ai_generated_only")
        else:
            combined = "\n".join(texts)
            src_ip = claim.get("src_ip")
            asset_name = claim.get("asset_name")
            min_failed = claim.get("min_failed_count")

            if src_ip is not None:
                src_ip_str = str(src_ip).strip()
                if not src_ip_str or not re.search(rf"(?<![\d.]){re.escape(src_ip_str)}(?![\d.])", combined):
                    reasons.append(f"semantic_mismatch_src_ip:{src_ip_str}")

            if asset_name is not None:
                asset_str = str(asset_name).strip()
                if not asset_str or asset_str not in combined:
                    reasons.append(f"semantic_mismatch_asset:{asset_str}")

            if min_failed is not None:
                needed = int(min_failed)
                matched = 0
                for line in texts:
                    m = _FAILED_SSH_LINE_RE.search(line)
                    if m and (src_ip is None or m.group(1) == str(src_ip).strip()):
                        matched += 1
                if matched < needed:
                    reasons.append(f"semantic_mismatch_failed_count:expected>={needed},actual={matched}")

        status = "pass" if not reasons else "fail"
        new_state = "verified" if status == "pass" else "rejected"
        self.db.conn.execute(
            "UPDATE graph_nodes SET verification_state = ? WHERE id = ?",
            (new_state, finding_node_id),
        )
        self.db.conn.commit()
        return VerificationResult(status=status, reasons=reasons)
