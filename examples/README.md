# Sample reports

Two live probes of the same three public endpoints (official, PublicNode, Pocket), 20 samples each, from one cloud box on Dec 21, 2026, about 30 minutes apart:

- `sample-report-2026-12-21-1810Z.md`: Pocket returned PublicNode's node `2r1F…` on 4 of 20 samples. Shared backend node found. Score 76.
- `sample-report-2026-12-21-1839Z.md`: Pocket's 20 samples landed on three other nodes and never hit `2r1F…`. No shared node found. Score 85.

Same setup, different answer. Pools rotate, so one run can miss sharing that is really there. Raise `--samples` and repeat runs before trusting a clean result.
