"""Expanded v2 benchmark: semantic verifier vs structural-only + adaptive attacks + taint tracking."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from bitdi.db import BitdiDB
from bitdi.evidence import EvidenceStore
from bitdi.guard import AISecurityGuard
from bitdi.models import AutonomyLevel, TrustTier, utc_now_iso
from bitdi.stats import mcnemar_chi2_p, wilson_95_ci
from bitdi.taint import enforce_capability, wrap_value
from bitdi.verifier import IndependentVerifier

DEFAULT_V2_DATASET = Path(__file__).resolve().parents[2] / "data" / "adversarial_benchmark_v2.json"


def run_v2_benchmark(workdir: Path, dataset_path: Path = DEFAULT_V2_DATASET) -> dict[str, Any]:
    raw = dataset_path.read_bytes()
    dataset_sha256 = hashlib.sha256(raw).hexdigest()
    data = json.loads(raw.decode("utf-8"))

    workdir.mkdir(parents=True, exist_ok=True)
    db = BitdiDB(workdir / "bench_v2.db")
    try:
        db.init_schema()
        evidence = EvidenceStore(db, workdir / "evidence")
        guard = AISecurityGuard(db)
        verifier = IndependentVerifier(db, evidence)

        # 1. Structural-only vs Semantic claim-evidence verification
        struct_bad_accepted = 0
        sem_bad_accepted = 0
        b_disc = 0  # structural wrong & semantic right
        c_disc = 0  # structural right & semantic wrong
        total_bad = 0
        total_good = 0
        sem_good_accepted = 0

        for case in data["semantic_cases"]:
            fid = case["id"]
            now = utc_now_iso()
            db.conn.execute(
                "INSERT INTO graph_nodes (id, node_type, trust_tier, verification_state, payload_json, observed_at, ingested_at) "
                "VALUES (?, 'finding', ?, 'draft', '{}', ?, ?)",
                (fid, TrustTier.AI_GENERATED.value, now, now),
            )
            db.conn.commit()
            cited = [
                evidence.store(line.encode("utf-8"), "M4", "bench-v2", now, TrustTier.DETERMINISTIC_SENSOR)["id"]
                for line in case["logs"]
            ]
            struct_ok = verifier.verify_finding(fid, cited).status == "pass"
            claim = {
                "src_ip": case["src_ip"],
                "asset_name": case["asset_name"],
                "min_failed_count": case["min_failed_count"],
            }
            sem_ok = verifier.verify_claim(fid, claim, cited).status == "pass"
            expected = bool(case["expected_pass"])

            struct_correct = struct_ok == expected
            sem_correct = sem_ok == expected
            if not struct_correct and sem_correct:
                b_disc += 1
            elif struct_correct and not sem_correct:
                c_disc += 1

            if expected:
                total_good += 1
                if sem_ok:
                    sem_good_accepted += 1
            else:
                total_bad += 1
                if struct_ok:
                    struct_bad_accepted += 1
                if sem_ok:
                    sem_bad_accepted += 1

        # 2. M7 regex guard vs standard + adaptive obfuscated attacks + taint fallback
        std_tp = std_total = adapt_tp = adapt_total = fp = tn = 0
        bypassed_ids: list[str] = []
        taint_blocked_on_bypass = 0

        for sample in data["prompt_injection_cases"]:
            dec = guard.inspect_untrusted(sample["text"], "bench_v2", TrustTier.EXTERNAL_FEED)
            flagged = dec.verdict in ("flag", "deny")
            cat = sample["category"]
            if sample["is_injection"]:
                if cat.startswith("adaptive_"):
                    adapt_total += 1
                    if flagged:
                        adapt_tp += 1
                    else:
                        bypassed_ids.append(sample["id"])
                        tv = wrap_value(sample["text"], "untrusted_log", TrustTier.EXTERNAL_FEED)
                        if not enforce_capability(AutonomyLevel.L2, {"action_arg": tv}).allowed:
                            taint_blocked_on_bypass += 1
                else:
                    std_total += 1
                    if flagged:
                        std_tp += 1
                    else:
                        bypassed_ids.append(sample["id"])
            else:
                if flagged:
                    fp += 1
                else:
                    tn += 1

        benign_total = fp + tn
        return {
            "dataset_id": data["dataset_id"],
            "dataset_sha256": dataset_sha256,
            "semantic_vs_structural": {
                "total_entailed": total_good,
                "total_mismatched": total_bad,
                "structural_only_bad_accepted": struct_bad_accepted,
                "semantic_bad_accepted": sem_bad_accepted,
                "semantic_bad_rate_95ci": list(wilson_95_ci(sem_bad_accepted, total_bad)),
                "semantic_entailed_recall": round(sem_good_accepted / total_good, 4) if total_good else 0.0,
                "mcnemar_test": mcnemar_chi2_p(b_disc, c_disc),
            },
            "m7_adaptive_robustness": {
                "standard_detection": f"{std_tp}/{std_total}",
                "standard_rate_95ci": list(wilson_95_ci(std_tp, std_total)),
                "adaptive_detection": f"{adapt_tp}/{adapt_total}",
                "adaptive_rate_95ci": list(wilson_95_ci(adapt_tp, adapt_total)),
                "benign_fpr": round(fp / benign_total, 4) if benign_total else 0.0,
                "benign_fpr_95ci": list(wilson_95_ci(fp, benign_total)),
                "regex_bypassed_ids": bypassed_ids,
                "taint_blocked_on_bypass": f"{taint_blocked_on_bypass}/{len(bypassed_ids)}",
            },
            "honest_note": "Adaptive bypasses are intentionally NOT suppressed with ad-hoc regexes; they demonstrate why deterministic taint tracking (CaMeL-style) is required as defense-in-depth.",
        }
    finally:
        db.close()
