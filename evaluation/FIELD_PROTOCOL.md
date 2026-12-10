# Independent review and Ghana field evaluation

The current scanner results use controlled fixtures. This protocol prepares separate evidence for independent review and field evaluation.

## Blind claim review

1. Freeze the package and retain the two case-set hashes printed in reviewer files.
2. Generate separate dossiers for two independent reviewers with `python evaluation/review_pack.py reviewer-a.json --seed reviewer-a` and the corresponding command for reviewer B.
3. Ask each reviewer to label each claim from its supplied evidence, record a rationale, and work independently before seeing the reference labels or tool verdicts.
4. Run `python evaluation/compare_reviews.py reviewer-a.json reviewer-b.json disagreements.json`. It checks that original wording and evidence are intact, then returns agreement counts and unresolved cases. A coordinator should retain both original files and record a separate adjudication rationale for each disagreement.
5. Collect a second panel with new wording and independent deployment evidence. Report false endorsement, supported-claim coverage, abstention, and detection of lost support separately. Do not merge field cases into classifier development before recording their results.

## Partner rollout measurements

1. Agree on eligible sites, test endpoints, client and network profiles, approved testing windows, and data-sharing terms with each participating institution.
2. Predeclare the protection target, time limit, success thresholds, and minimum number of pairs per profile. Keep a locally controlled register of assessment IDs, client versions, implementation versions, test dates, and protocol deviations.
3. Use the benchmark input template to pair baseline and candidate attempts on the same authorized profile. Record successful hostname and certificate verification, the negotiated target, and elapsed time. Include timeouts and failed handshakes.
4. Sample across devices, sites, and time blocks. Keep repeated trials traceable to a local pseudonymous cluster identifier so analysis can account for dependence. Export only the aggregate profile summaries for sharing.
5. Analyze partner observations separately from the synthetic demonstration. Report planned and realized sample sizes, missing profiles, and any restrictions on generalizability. Review the results with partners before publication.

The packaged software does not recruit reviewers or collect institutional field measurements.

## Freeze and score a separate field panel

Obtain approval for collection and evidence sharing. Have the coordinator prepare new claim wording, distinct endpoint and client observations, and dated before-and-after assessments where available. Export each assessment as JSON. Remove institution names, domains and other identifiers from the **claim text** and use generic case IDs. Before releasing dossiers, check that remaining profile names and timestamps are suitable for the reviewers to receive. The freezer replaces endpoint identifiers and removes unrelated report fields. It does not redact prose or verify who supplied the source files.

Use a JSON manifest with local paths relative to the manifest. Each transition must refer to the same endpoint and transport, with strictly increasing recording times.

```json
{
  "claims": [
    {"id": "F01", "claim": "The portal uses post-quantum server authentication.", "report": "assessment.json"}
  ],
  "transitions": [
    {"id": "T01", "claim": "The portal uses hybrid key exchange.", "before": "before.json", "after": "after.json"}
  ]
}
```

Run from the scanner directory and use a fresh output file for each command.

```
python evaluation/field_review.py freeze manifest.json field.json
python evaluation/field_review.py review field.json reviewer-a.json --seed reviewer-a
python evaluation/field_review.py review field.json reviewer-b.json --seed reviewer-b
python evaluation/field_review.py compare field.json reviewer-a.json reviewer-b.json disagreements.json
python evaluation/field_review.py score field.json reviewer-a.json reviewer-b.json disagreements.json results.json
```

Share only the individual blinded dossiers with each reviewer. Each person fills their identifier, decisions and rationale. Supply the completed dossiers to the comparison command. Where judgments disagree, a third person fills the adjudicator identifier and each final decision and rationale in the disagreement file before scoring. Retain the immutable field set, the two original reviewer responses and the adjudication. The scoring command validates the hashes and original evidence, then returns reviewer agreement, false endorsements, endorsement precision and recall, requests for clarification, loss detection and false loss alerts as numerator/denominator pairs. A zero denominator means the metric is undefined for that panel. Keep independent field results separate from controlled results and from development or tuning.

Use `python evaluation/field_review.py template field-manifest.json` to create a starter manifest. Replace its example filenames with fresh, authorized assessment exports. The version-2 freezer records an SHA-256 digest of the evaluation engine. Score with the same release after reviewer adjudication. Keep the frozen file and completed reviewer dossiers unedited except for the designated labeling fields. The CLI cannot certify the independence of the people or deployments supplying the data.
