# QAnanse Claim Checker evaluation

**Scope** · 63 claims and 17 transitions across 10 controlled TLS evidence cases.
A transition models two assessments of the same service before and after a configuration or evidence change.

**Label provenance** · Reference labels authored from the stated scenario facts. No independent TLS expert has reviewed or adjudicated these labels.

| Claim-level metric | QAnanse | Hybrid-only baseline |
|---|---:|---:|
| False endorsement rate among non-endorsable claims (primary) | 0/43 (0.0%) | 28/43 (65.1%) |
| Fraction of endorsements that were wrong | 0/16 (0.0%) | 28/44 (63.6%) |
| Supported reference claims endorsed | 16/20 (80.0%) | 16/20 (80.0%) |
| Claims for which clarification was requested | 13/63 (20.6%) | 0/63 (0.0%) |

QAnanse requested clarification on 5 of 5 ambiguous reference claims and on 4 supported reference claims.
A non-endorsable claim includes both unsupported and ambiguous reference labels. An endorsement requires the checker’s overall verdict to be Supported.
The baseline endorses any claim for a report with a verified hybrid handshake. It does not inspect the wording.

| Lost-support detection | QAnanse | Hybrid-only baseline |
|---|---:|---:|
| Correct alerts | 10 | 6 |
| False alerts | 0 | 1 |
| Missed losses | 1 | 5 |
| Correct non-alerts | 6 | 5 |

A QAnanse alert fires if any previously supported clause changes to a different verdict. The baseline alerts when its endpoint-level ready flag changes to false.

## Failure analysis

- **Missed loss T15** · Clients with compatible software can negotiate a hybrid key exchange here. The original scan supported compatible clients but the scanner grammar may fail to recognize that wording.

## Live loopback cross-check

Runtime · OpenSSL 3.5.7 9 Jun 2026 (Library: OpenSSL 3.5.7 9 Jun 2026)

| Controlled configuration | Profiles matching fixture |
|---|---:|
| mixed | 3/3 |
| classical | 3/3 |
| untrusted | 3/3 |
| hybrid_only | 3/3 |

Matches compare profile names and handshake completion, plus the group, signature, and binary trust result for completed handshakes.
The raw loopback observations were also scored on the matching subset of 36 claims and 8 transitions. False endorsements were 0/25 (0.0%) for QAnanse and 15/25 (60.0%) for the baseline.
The primary scoring uses fixed fixtures for replayability and includes configurations outside the live matrix.

## Interpretation

This is a focused engineering evaluation. The cases are purposively selected, some share an evidence fixture, and the scores do not estimate real-world error rates. Independent expert review and a separately authored claim set are needed for research validation.
The Ghana benchmark remains a synthetic demonstration. The optional GPT explainer was excluded from scoring and its live API behavior remains unverified.
