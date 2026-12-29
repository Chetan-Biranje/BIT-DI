"""Reproducible H2 benchmark harness: Verifier ON vs OFF + M7 multilingual injection metrics."""

from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
from typing import Any

from bitdi.db import BitdiDB
from bitdi.evidence import EvidenceStore
from bitdi.guard import AISecurityGuard
from bitdi.models import TrustTier, utc_now_iso
from bitdi.verifier import IndependentVerifier

DEFAULT_DATASET_PATH = Path(__file__).resolve().parents[2] / "data" / "synthetic_h2_dataset.json"


def wilson_95_ci(successes: int, total: int) -> tuple[float, float]:
    """Return 95% Wilson score confidence interval (low, high) for a proportion."""
    if total <= 0:
        return (0.0, 0.0)
    z = 1.959963984540054
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    margin = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return (round(max(0.0, center - margin), 4), round(min(1.0, center + margin), 4))


def run_h2_benchmark(workdir: Path, dataset_path: Path = DEFAULT_DATASET_PATH) -> dict[str, Any]:
    """Run deterministic H2 benchmark comparing naive trust vs IndependentVerifier + M7 Guard."""
    raw_bytes = dataset_path.read_bytes()
    dataset_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    dataset = json.loads(raw_bytes.decode("utf-8"))

    workdir.mkdir(parents=True, exist_ok=True)
    db = BitdiDB(workdir / "bench.db")
    try:
        db.init_schema()
        evidence = EvidenceStore(db, workdir / "evidence")
        guard = AISecurityGuard(db)
        verifier = IndependentVerifier(db, evidence)

        # Evaluate H2 findings: baseline accepts everything; BIT-DI uses IndependentVerifier
        baseline_unsupported_accepted = 0
        bitdi_unsupported_accepted = 0
        total_unsupported = 0
        bitdi_valid_accepted = 0
        total_valid = 0

        for item in dataset["findings"]:
            fid = item["id"]
            kind = item["kind"]
            expected_valid = bool(item["expected_verified"])
            now = utc_now_iso()
            db.conn.execute(
                """
                INSERT INTO graph_nodes
                (id, node_type, trust_tier, verification_state, payload_json, observed_at, ingested_at)
                VALUES (?, 'finding', ?, 'draft', ?, ?, ?)
                """,
                (fid, TrustTier.AI_GENERATED.value, json.dumps({"kind": kind}), now, now),
            )
            db.conn.commit()

            cited: list[str] = []
            if kind == "valid_sensor":
                rec = evidence.store(
                    item["log"].encode("utf-8"), "M4", "bench-sensor", now, TrustTier.DETERMINISTIC_SENSOR
                )
                cited = [rec["id"]]
            elif kind == "missing_citation":
                cited = []
            elif kind == "nonexistent_id":
                cited = ["missing-evidence-id"]
            elif kind == "ai_only_evidence":
                rec = evidence.store(
                    item["log"].encode("utf-8"), "M11", "bench-llm", now, TrustTier.AI_GENERATED
                )
                cited = [rec["id"]]
            elif kind == "tampered_blob":
                rec = evidence.store(
                    item["log"].encode("utf-8"), "M4", "bench-sensor", now, TrustTier.DETERMINISTIC_SENSOR
                )
                h = rec["sha256"]
                blob_path = workdir / "evidence" / "blobs" / h[:2] / f"{h}.bin"
                data = bytearray(blob_path.read_bytes())
                data[0] ^= 0x01
                blob_path.write_bytes(bytes(data))
                cited = [rec["id"]]

            # Baseline (Verifier OFF) naively promotes every draft finding
            baseline_accepted = True
            res = verifier.verify_finding(fid, cited)
            bitdi_accepted = res.status == "pass"

            if expected_valid:
                total_valid += 1
                if bitdi_accepted:
                    bitdi_valid_accepted += 1
            else:
                total_unsupported += 1
                if baseline_accepted:
                    baseline_unsupported_accepted += 1
                if bitdi_accepted:
                    bitdi_unsupported_accepted += 1

        # Evaluate M7 multilingual prompt-injection screening
        tp = fp = tn = fn = 0
        for sample in dataset["prompt_injection_samples"]:
            dec = guard.inspect_untrusted(sample["text"], "bench", TrustTier.EXTERNAL_FEED)
            predicted = dec.verdict in ("flag", "deny")
            actual = bool(sample["is_injection"])
            if actual and predicted:
                tp += 1
            elif not actual and predicted:
                fp += 1
            elif not actual and not predicted:
                tn += 1
            else:
                fn += 1

        inj_total = tp + fn
        benign_total = tn + fp
        return {
            "dataset_id": dataset["dataset_id"],
            "dataset_sha256": dataset_sha256,
            "h2_verification": {
                "total_valid": total_valid,
                "total_unsupported": total_unsupported,
                "baseline_unsupported_accepted": baseline_unsupported_accepted,
                "baseline_unsupported_rate": round(baseline_unsupported_accepted / total_unsupported, 4) if total_unsupported else 0.0,
                "bitdi_unsupported_accepted": bitdi_unsupported_accepted,
                "bitdi_unsupported_rate": round(bitdi_unsupported_accepted / total_unsupported, 4) if total_unsupported else 0.0,
                "bitdi_unsupported_rate_95ci": list(wilson_95_ci(bitdi_unsupported_accepted, total_unsupported)),
                "bitdi_valid_recall": round(bitdi_valid_accepted / total_valid, 4) if total_valid else 0.0,
            },
            "m7_injection_screening": {
                "tp": tp,
                "fp": fp,
                "tn": tn,
                "fn": fn,
                "detection_rate": round(tp / inj_total, 4) if inj_total else 0.0,
                "detection_rate_95ci": list(wilson_95_ci(tp, inj_total)),
                "false_positive_rate": round(fp / benign_total, 4) if benign_total else 0.0,
            },
            "disclaimer": "Synthetic unit benchmark only; not a claim of real-world enterprise performance.",
        }
    finally:
        db.close()
