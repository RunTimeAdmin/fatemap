# Sample reports

Real reports from FateMap, made on Dec 21, 2026 by probing the same three public endpoints: the official Solana RPC, PublicNode and Pocket.

- **Start here:** [21:55 UTC](sample-report-2026-12-21-2155Z.md), score 70. PublicNode and Pocket returned the same node identity, and the cross-check shows why that doesn't prove your other calls share a node.
- [18:10 UTC](sample-report-2026-12-21-1810Z.md), score 76. Pocket returned PublicNode's node `2r1F…` on 4 of 20 samples.
- [18:39 UTC](sample-report-2026-12-21-1839Z.md), score 85. Half an hour later, Pocket's 20 samples landed on three other nodes and never hit `2r1F…`.

The last two show why one run isn't enough: same setup, different answer. Providers rotate their nodes, so raise `--samples` and repeat the probe before you trust a clean result.

Those two also come from an earlier version without the cross-check, so don't compare their scores with the first one. Where they say "traffic", read "`getIdentity` samples". Their country codes show where an address block is registered, not where the server is.

For which free endpoints share a front-door network today, see [live.fatemap.dev/rpc](https://live.fatemap.dev/rpc). It looks at front doors only, not the nodes behind them.

To make your own, see the [quick start](../README.md#quick-start).
