# Sample reports

**Start with this one:** `sample-report-2026-12-21-2155Z.md`, made with the cross-check. PublicNode and Pocket returned the same node identity, and the cross-check shows why that doesn't prove your other calls share a node. Score 70. The probe ran at 21:55 UTC; the labels are from the version that marks a disputed shared node INFERRED.

## Older reports, before the cross-check

Two live probes of the same three public endpoints (official, PublicNode, Pocket), 20 samples each, from one cloud box on Dec 21, 2026, about 30 minutes apart:

- `sample-report-2026-12-21-1810Z.md`: Pocket returned PublicNode's node `2r1F…` on 4 of 20 samples. Shared backend node found. Score 76.
- `sample-report-2026-12-21-1839Z.md`: Pocket's 20 samples landed on three other nodes and never hit `2r1F…`. No shared node found. Score 85.

Same setup, different answer. Pools rotate, so one run can miss sharing that is really there. Raise `--samples` and repeat runs before trusting a clean result.

**Read these two with care.** Both were made before the end-to-end audit on the same day. Their "20% of pocket's traffic goes to a node your primary also uses" line overstates the evidence: later tests showed PublicNode serves other calls from different nodes than the one that answers `getIdentity`, and 0 of 58 `minimumLedgerSlot` calls to Pocket matched a PublicNode node. The country codes are where the address block is registered, not where the server is. Current versions word both differently, cross-check which node serves other calls, and ignore drift that luck could explain, so their scores are not comparable with these.
