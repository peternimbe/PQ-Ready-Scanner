# Claim verdict mode comparison

Binary accuracy is the fraction of claims correctly endorsed or withheld. A withheld supported claim counts as an error. Unsupported and ambiguous claims both need withholding.
False endorsement is the fraction of non-endorsable claims wrongly marked Supported.
The cases have scenario-based reference labels. They have not been independently reviewed and do not establish field accuracy.
The classifier training examples are in claim_models.py. The prior panel was used during development. The additional wording panel uses separate phrases but shares the same TLS fixtures.

## Prior evaluation cases

| Verdict mode | Binary accuracy | False endorsements | Supported claims endorsed | Clarification requested | Lost-support cases caught |
|---|---:|---:|---:|---:|---:|
| Rule-based | 59/63 (93.7%) | 0/43 (0.0%) | 16/20 (80.0%) | 13/63 (20.6%) | 10/11 (90.9%) |
| Classical ML | 63/63 (100.0%) | 0/43 (0.0%) | 20/20 (100.0%) | 9/63 (14.3%) | 11/11 (100.0%) |
| Quantum ML (simulated) | 63/63 (100.0%) | 0/43 (0.0%) | 20/20 (100.0%) | 9/63 (14.3%) | 11/11 (100.0%) |

## Additional wording cases

| Verdict mode | Binary accuracy | False endorsements | Supported claims endorsed | Clarification requested | Lost-support cases caught |
|---|---:|---:|---:|---:|---:|
| Rule-based | 18/26 (69.2%) | 0/18 (0.0%) | 0/8 (0.0%) | 26/26 (100.0%) | N/A |
| Classical ML | 24/26 (92.3%) | 0/18 (0.0%) | 6/8 (75.0%) | 15/26 (57.7%) | N/A |
| Quantum ML (simulated) | 23/26 (88.5%) | 0/18 (0.0%) | 5/8 (62.5%) | 17/26 (65.4%) | N/A |

Classical ML uses nearest-example matching on TF-IDF word features. Quantum ML uses maximum state fidelity with labeled examples after an exact six-qubit simulation. Both run offline and apply semantic checks before the TLS evidence verdict. Quantum mode uses a simulator and no quantum hardware.
These samples do not establish a quantum performance advantage. The deterministic checker remains the default.
