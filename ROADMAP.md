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


---

## 13. Three-year Cyber Risk Reduction Programme (January 2027–December 2029)

**Project role:** BIT-DI is the portfolio's **defensive telemetry, threat detection, threat intelligence, and incident investigation plane**. Its job is to help authorized defenders identify suspicious activity with traceable evidence and calibrated uncertainty; it must not autonomously take high-impact actions from unverified model output.

### BIT-DI work packages
1. **Telemetry foundations:** normalize identity, endpoint, network, DNS, email, cloud, application, and approved security-device events. Preserve source IDs, event/ingestion times, parser versions, clock quality, missingness, and transformation lineage.
2. **Threat intelligence:** ingest trusted, licensed, versioned indicators and behavior knowledge; record source confidence, age, context, expiration, and false-positive risk. An indicator match is not proof of compromise.
3. **Detection engineering:** maintain interpretable rules first; evaluate correlation across identity, asset, time, process, network, and cloud context. Map behaviors to MITRE ATT&CK as descriptive coverage, not as proof.
4. **Identity and account defense:** detect anomalous authentication patterns, risky privilege changes, impossible or unusual session context where data permits, and suspicious account lifecycle events; protect identifiers through pseudonymization.
5. **Ransomware and data-impact readiness:** detect suspicious mass file changes and backup/restore service anomalies using benign synthetic fixtures; validate alert-to-response evidence without creating destructive payloads.
6. **Cloud, web, and API monitoring:** identify exposed assets, unusual API behavior, risky configuration changes, excessive permissions, and service-account misuse from authorized logs.
7. **Detection quality:** calibrate confidence, measure false alerts per host/day, monitor drift, support abstention, and distinguish anomaly from confirmed malicious activity.
8. **SOC workflow:** deduplicate alerts, build evidence timelines, show supporting/contradicting/missing telemetry, preserve analyst decisions, and measure investigation workload.
9. **Resilience and response integration:** test ingestion backpressure, sensor outages, time skew, late/duplicate events, data retention, incident escalation, and human-approved containment workflows.

### Three-year milestones

| 2027 Q1–Q2 | Establish authorized data-source inventory, schema, privacy model, threat taxonomy, and baseline rule-only detectors using documented datasets/synthetic lab telemetry. | Dataset cards, lineage, leakage-safe baseline. |
| 2027 Q3–Q4 | Add identity/asset context, event correlation, rule lifecycle, evidence timelines, and alert deduplication. | Held-out scenario results and analyst-readable evidence. |
| 2028 Q1–Q2 | Evaluate cross-environment and chronological generalization, cloud/API telemetry, threat-intelligence freshness, and drift monitoring. | Cross-domain degradation and calibration report. |
| 2028 Q3–Q4 | Validate incident triage, alert prioritization, privacy controls, high-volume ingestion, sensor failure, and human-approved response workflows. | Resilience and operational-efficiency report. |
| 2029 Q1–Q2 | Pilot with consenting telemetry owners; compare alert quality and investigation outcomes against existing baseline processes. | Consent, retention, legal and security review; pilot report. |
| 2029 Q3–Q4 | Independent reproduction on held-out environments/datasets; publish rules, schemas, dataset cards, and limits. | Reproducibility package and research report. |

### Success metrics and acceptance criteria

- Incident-level precision/recall and false alerts per host-day; report base rates and confidence intervals.
- Mean/median time to detect and investigate, measured with consistent event start/end definitions.
- Detection delay, alert deduplication rate, analyst-confirmed relevance, and unsupported-alert rate.
- Cross-host, cross-environment, and chronological performance degradation.
- Calibration (Brier score/ECE and reliability plots), abstention coverage, and subgroup performance.
- Telemetry coverage, event loss, ingestion lag, clock skew, parser error, and data freshness.
- Threat-intelligence indicator freshness and false-positive contribution.
- Privacy leakage and retention compliance.
- No automated account lockout, host isolation, or destructive containment solely from unverified AI output; human approval and rollback are required.


### Portfolio-wide defensive capability baseline (all four projects)

The following capabilities are necessary at the **environment/organization level** to reduce common cyber risks. The four repositories may research, validate, and provide evidence for selected capabilities; they cannot substitute for an organization deploying and operating the relevant controls.

| Risk area | Required defensive capabilities | Primary portfolio contribution |
|---|---|---|
| Governance and exposure | Asset ownership, data classification, risk register, security policies, third-party inventory, security contact and escalation | OAS-DI assurance; Rakshika evidence |
| Account takeover and privilege abuse | MFA/passkeys where supported, phishing-resistant authentication for privileged roles, least privilege, separate admin accounts, access reviews, secure recovery, session revocation | OAS-DI control assurance; BIT-DI detection; Raksha AI-tool authorization |
| Known vulnerabilities | Complete asset/software inventory, supported versions, secure configuration, risk-based patching, exposure reduction, verified remediation and exception expiry | OAS-DI assessment/retest; BIT-DI exposure telemetry; Rakshika advisory evidence |
| Malware and ransomware | Endpoint protection/EDR, application control where appropriate, email/web filtering, restricted macros/scripts, segmentation, tested offline/immutable backups, restore drills | BIT-DI detection; OAS-DI control evidence; Rakshika incident knowledge |
| Phishing and social engineering | Email authentication and filtering, phishing-resistant MFA, user reporting path, verified payment/change procedures, role-based awareness | BIT-DI signals; Raksha agent/email-content boundaries; Rakshika evidence |
| Network and service compromise | Secure configuration, segmentation, firewall/egress policy, DNS protections, remote access hardening, exposed-service review, DDoS preparedness with providers | OAS-DI authorized assurance; BIT-DI telemetry |
| Cloud and API abuse | Strong workload identity, short-lived credentials, secrets vault, least-privilege IAM, API authentication/authorization, rate limits, audit logs, configuration review | OAS-DI assurance; BIT-DI cloud/API detection; Raksha tool boundary research |
| Software supply chain | SSDF practices, dependency inventory/SBOM, dependency and secret scanning, signed artifacts, protected CI/CD, reproducible builds where feasible, supplier risk review | OAS-DI provenance; Raksha model/dependency integrity; Rakshika reproducibility |
| Data leakage and privacy | Data classification, encryption in transit/at rest, key management, DLP proportionate to risk, minimization, retention/deletion, tenant isolation | Raksha data boundary research; OAS-DI evidence controls; Rakshika audit |
| Insider and misuse risks | Joiner/mover/leaver controls, least privilege, separation of duties, monitored privileged activity, fair and privacy-preserving review | OAS-DI authorization; BIT-DI anomaly context; Rakshika evidence |
| AI systems and agents | Untrusted-input boundaries, deterministic tool authorization, retrieval provenance, output validation, model/artifact integrity, data-loss controls, human approval for consequential actions | Raksha primary; OAS-DI authorization assurance; BIT-DI monitoring; Rakshika claim audit |
| Incident response and recovery | Named incident roles, contact tree, evidence preservation, playbooks, legal/regulatory escalation, tested restoration, lessons learned | BIT-DI detection; OAS-DI evidence; Rakshika timeline; Raksha AI incident logs |
| IoT/OT/critical systems | Accurate asset inventory, segmentation, controlled remote access, vendor patch process, configuration backups, passive monitoring, safety and availability review | BIT-DI passive telemetry; OAS-DI scoped assurance |

### 36-month execution sequence and cross-project gates

| Period | Portfolio objective | Required exit evidence |
|---|---|---|
| 2027 — Establish trustworthy foundations | Baseline repository and threat-model audits; define shared taxonomy and data contracts; map controls to NIST CSF 2.0; set privacy, authorization, secure development, evidence, and dataset governance; reproduce existing baselines before proposing new claims. | Baseline report; asset/data inventories for each lab; threat models; protocol preregistration; source/licence records; reproducible baseline runs. |
| 2028 — Validate defensive effectiveness | Conduct controlled experiments, ablations, cross-environment and temporal holdouts; integrate only through documented interfaces; evaluate false positives, usability, latency, privacy, resilience, and operational cost. | Held-out evaluation; failure analysis; threat-model updates; independent code/security review; no unresolved critical safety or authorization defects. |
| 2029 — Independent validation and carefully scoped pilots | Run pilots only with written authorization and consenting owners; compare against a pre-defined baseline; test recovery and incident workflows; obtain independent reproduction and publish negative as well as positive results. | Signed scope/consent; privacy and safety review; pilot report; independent reproduction; limitations, residual risk, maintenance and disclosure plans. |

### Portfolio interfaces and non-duplication rules

- **OAS-DI →** owns assessment authorization, scope enforcement, control assurance, remediation verification, and evidence integrity.
- **Raksha →** owns AI-agent input trust, tool authorization, memory/RAG security, and model/runtime security evaluation.
- **BIT-DI →** owns defensive event telemetry, detection/correlation, threat intelligence, alert quality, and investigation support.
- **Rakshika →** owns source/claim provenance, advisory and research evidence validation, reproducibility, and audit of security claims.
- Shared schemas must be versioned and documented. A project may consume another project's output only through an explicit, authenticated, least-privilege interface with provenance.
- No model-generated score alone may trigger destructive containment, account suspension, data deletion, or other high-impact actions. Require authorized human approval, rollback, and audit.
- No live third-party scanning, exploitation, credential testing, or production changes without explicit written authorization and a bounded scope. Prefer synthetic data, public licensed datasets, and isolated labs.
- Keep planned, implemented, tested, independently reproduced, and verified states separate. A roadmap entry is not evidence of implementation.

### Measurement framework: prove risk reduction, not feature count

Before each experiment or pilot, define the population, observation window, denominator, baseline, primary outcome, exclusions, confidence interval method, and stopping rule. Use matched or stratified comparisons where possible; account for changes in exposure, asset count, user population, and telemetry coverage. Report negative results and uncertainty.

Track a balanced set of indicators:
- **Exposure:** unknown assets, externally exposed services, unsupported software, overdue critical vulnerabilities, expired exceptions.
- **Identity:** MFA coverage, privileged-account separation, stale accounts, excessive permissions, revocation time.
- **Detection:** telemetry coverage, event loss, detection delay, incident precision/recall, false alerts per host-day, calibration.
- **Response:** time to triage/contain/recover, playbook completion, evidence completeness, escalation timeliness.
- **Resilience:** backup coverage, restore-test success, recovery time objective (RTO) and recovery point objective (RPO) achievement.
- **Software/AI supply chain:** dependency inventory coverage, secret findings resolved, signed-artifact verification, tool authorization failures.
- **Human and governance:** reporting uptake, approval comprehension, control ownership, overdue corrective actions.
- **Research validity:** independent reproduction rate, dataset leakage checks, annotation agreement, confidence intervals, and unresolved limitations.

Targets must be set only after a measured baseline and risk assessment. Do not promise a universal percentage reduction in attacks: attack volume is influenced by external actors, sector, exposure, and reporting. Prefer demonstrable reductions in preventable control gaps, unauthorized actions, time-to-detect/respond, recovery time, and validated residual risk.

### India-specific operational and legal review

For any India-based organizational pilot, confirm current CERT-In directions, applicable incident-reporting obligations, log-retention and time-synchronization requirements, privacy/data-protection obligations, sectoral rules, contracts, and disclosure duties with qualified legal/compliance owners. The CERT-In Directions dated 28 April 2022 include specified incident reporting and ICT-log requirements; applicability and current interpretation must be checked for the actual entity and incident. This roadmap is not legal advice and does not replace an organization's incident-response or regulatory process.

### Core standards and primary references

- NIST Cybersecurity Framework 2.0: https://www.nist.gov/cyberframework and https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf
- CISA Cross-Sector Cybersecurity Performance Goals: https://www.cisa.gov/cross-sector-cybersecurity-performance-goals
- NIST Secure Software Development Framework (SP 800-218): https://csrc.nist.gov/pubs/sp/800/218/final
- NIST Incident Response Recommendations (SP 800-61 Rev. 3): https://csrc.nist.gov/pubs/sp/800/61/r3/final
- CERT-In Directions (28 April 2022): https://www.cert-in.org.in/PDF/CERT-In_Directions_70B_28.04.2022.pdf
- MITRE ATT&CK: https://attack.mitre.org/
- OWASP Top 10 and OWASP GenAI Security Project: https://owasp.org/www-project-top-ten/ and https://genai.owasp.org/
- NIST AI Risk Management Framework: https://www.nist.gov/itl/ai-risk-management-framework

**Programme status: PLANNED.** Adding this plan to a repository does not mean controls have been deployed, attacks have been reduced, experiments have passed, or the projects are production-ready.
