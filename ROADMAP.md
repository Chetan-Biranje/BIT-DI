# BIT-DI — Advanced Defensive Threat Intelligence & Detection Research Roadmap

Status: Research roadmap; no novelty claim is verified.  
Scope: Defensive telemetry analytics, identity/asset context, detection reliability, evidence lineage, uncertainty, and analyst-support research.

## 1. Mission

Study how heterogeneous security telemetry can become reliable, explainable, uncertainty-aware defensive findings without overstating what the data proves.

Central question: Can context-aware correlation and calibrated uncertainty improve detection reliability across changing environments while keeping false positives, detection delay, and resource cost within measurable limits?

BIT-DI is for authorized monitoring, synthetic datasets, and isolated labs; it is not an offensive automation platform.

## 2. Research ownership

BIT-DI owns event ingestion/normalization, asset and identity context, detection/correlation, alert deduplication, investigation support, evidence lineage, confidence calibration, and drift monitoring. OAS-DI owns assessment authorization; Raksha owns agent prompt-injection/tool security; Rakshika owns scholarly evidence auditing.

## 3. Prior-art map

| Area | Baseline | Comparison |
|---|---|---|
| Incident response | NIST SP 800-61 Rev. 3: https://csrc.nist.gov/pubs/sp/800/61/r3/final | Detection/response lifecycle |
| Threat behavior | MITRE ATT&CK: https://attack.mitre.org/ | Technique mapping and coverage limits |
| Threat intelligence | STIX 2.1: https://docs.oasis-open.org/cti/stix/v2.1/ | Entity/relationship interoperability |
| Detection rules | Sigma: https://sigmahq.io/ | Rule portability and semantics |
| IDS datasets | CIC datasets: https://www.unb.ca/cic/datasets/ids.html | Provenance, leakage, realism |
| Network telemetry | Zeek: https://zeek.org/ | Event semantics and sensor assumptions |
| Common schema | Elastic ECS: https://www.elastic.co/guide/en/ecs/current/index.html | Normalization compatibility |
| Calibration | Scikit-learn: https://scikit-learn.org/stable/modules/calibration.html | Reliability diagrams and Brier score |
| Risk management | NIST AI RMF: https://www.nist.gov/itl/ai-risk-management-framework | Validity and monitoring |

Review current peer-reviewed intrusion detection, anomaly detection, graph correlation, concept drift, and uncertainty estimation research. ATT&CK mapping alone is not detection validation.

## 4. Candidate research questions

### RQ1 — Cross-source correlation
Can identity, asset, and time context improve multi-event investigation compared with isolated event rules?

H1: Contextual correlation improves incident-level recall at a pre-specified false-positive budget on held-out scenarios.

Metrics: incident precision/recall, false alerts per host-day, analyst-confirmed relevance.

### RQ2 — Generalization under shift
How much does detection degrade when operating systems, users, event sources, and traffic patterns change?

H2: Drift monitoring and calibrated abstention reduce overconfident incorrect alerts under selected distribution shifts.

Metrics: cross-domain F1, degradation, drift delay, abstention coverage.

### RQ3 — Confidence calibration
Does confidence correspond to observed correctness across attack families and environments?

H3: Representative calibration improves reliability metrics without hiding subgroup failures.

Metrics: ECE, Brier score, reliability diagrams, subgroup calibration.

### RQ4 — Evidence-backed investigation
Can each alert be traced to exact events, transformations, and rule/model versions?

Metrics: evidence completeness, analyst agreement, investigation time, unsupported-alert rate.

### RQ5 — Privacy-preserving identity context
Can pseudonymized identity context support detection while limiting direct identifier exposure?

Metrics: detection utility, re-identification risk, data minimization, retention compliance.

## 5. Advanced workstreams

### W1. Canonical telemetry and provenance
Define versioned normalized events. Preserve source event ID, sensor/parser version, event time, ingestion time, and transformation lineage. Track clock skew, missing fields, duplicates, late arrival, and parsing uncertainty. Reject silent coercion of malformed fields.

### W2. Asset and identity context
Represent authorized assets and identity aliases with validity intervals and provenance. Distinguish observed from verified identity. Discovery must never imply authorization. Pseudonymize identifiers early and isolate mapping keys.

### W3. Detection and correlation
Establish interpretable rules before complex models. Evaluate temporal, identity, and asset-context correlation. Version rules, features, and models. Prevent circular evidence. ATT&CK mapping is descriptive taxonomy, not proof that an attack occurred.

### W4. Uncertainty and drift
Calibrate on representative validation data. Monitor input drift and outcome drift separately. Use abstention or analyst review for out-of-distribution conditions. Evaluate subgroup performance and missing telemetry. Do not call an anomaly score an attack probability unless validated and calibrated.

### W5. Evidence-backed investigation
Build event-to-alert lineage with immutable references or content digests where appropriate. Explain supporting, contradicting, and missing observations. Prevent feedback loops from silently changing ground truth. Define redaction and retention.

### W6. Operational efficiency
Measure throughput, memory, storage, alert volume, and detection delay. Test backpressure, event loss, duplicates, late events, and sensor outages. Define safe degradation when context or inference services fail.

## 6. Experimental program

| Experiment | Baseline | Metrics |
|---|---|---|
| Rule-only vs context correlation | Existing rules | Incident precision/recall |
| Cross-dataset evaluation | Random split | Cross-domain F1/degradation |
| Temporal holdout | Random split | Future-period performance |
| Drift injection | Stable distribution | Detection delay/calibration drift |
| Missing/late telemetry | Complete logs | Robustness/false alerts |
| Confidence calibration | Raw score | ECE/Brier |
| Evidence lineage | Alert without provenance | Evidence completeness |
| Privacy transformation | Raw identifiers | Utility/privacy trade-off |
| Load/resilience | Normal ingestion | Throughput, p95, loss rate |

Prefer multiple datasets with distinct documented environments. Use chronological and environment-based splits; avoid random-only splits that leak host/user/session patterns. Record license, version, checksum, label-generation process, and synthetic artifacts. Public labels are imperfect annotations, not ground truth. Use only authorized telemetry.

## 7. Statistical requirements

Pre-register primary metrics and thresholds. Report confidence intervals, effect sizes, prevalence, and false-positive rates at operationally meaningful recall. Use grouped/clustered analysis where events share hosts, sessions, or days. Keep test labels isolated from feature engineering. Publish negative and inconclusive results.

## 8. Milestones

| Phase | Window | Deliverable | Exit gate |
|---|---|---|---|
| P0 Baseline audit | Weeks 1–2 | Code/data/CI/architecture status | Claims tied to evidence |
| P1 Prior-art | Weeks 3–6 | IDS literature matrix | Baselines and datasets mapped |
| P2 Data governance | Weeks 7–9 | Dataset cards, schema, privacy model | Provenance/license checked |
| P3 Protocol design | Weeks 10–12 | Scenarios, metrics, statistical plan | Leakage/validity review |
| P4 Baseline replication | Months 4–5 | Rule/model baseline | Reproducible pipeline |
| P5 Generalization | Months 6–7 | Cross-domain/temporal results | Held-out evaluation |
| P6 Calibration/evidence | Months 8–9 | Uncertainty and lineage study | Calibration/audit gates |
| P7 Resilience | Months 10–11 | Load and failure report | Operational limits documented |
| P8 Research output | Month 12 | Paper/report and reproducibility package | Claims supported |

## 9. Safety, ethics, privacy

Use authorized telemetry, compliant public datasets, or synthetic lab data. Minimize personal identifiers and pseudonymize early. Restrict sensitive logs and define retention/deletion. Do not automatically block systems based only on unverified model output. Keep human review for high-impact response actions.

## 10. Falsification criteria

Narrow or reject if improvements vanish under temporal/cross-environment holdout; leakage explains high scores; calibration fails under realistic shift; false-positive volume is operationally unacceptable; lineage is incomplete; or privacy transformation creates unacceptable re-identification risk.

## 11. Status vocabulary

Use PLANNED, IMPLEMENTED, TESTED, REPRODUCED, VERIFIED, and BLOCKED. Synthetic benchmark results do not establish real-world effectiveness. CI success does not establish detection quality. ATT&CK coverage does not establish complete threat coverage.

## 12. References

- NIST SP 800-61 Rev. 3: https://csrc.nist.gov/pubs/sp/800/61/r3/final
- MITRE ATT&CK: https://attack.mitre.org/
- OASIS STIX 2.1: https://docs.oasis-open.org/cti/stix/v2.1/
- Sigma: https://sigmahq.io/
- CIC IDS datasets: https://www.unb.ca/cic/datasets/ids.html
- Zeek: https://zeek.org/
- NIST AI RMF: https://www.nist.gov/itl/ai-risk-management-framework

**Novelty status: UNVERIFIED.** Threat correlation, graph analytics, anomaly detection, calibration, and drift monitoring have substantial prior art.
