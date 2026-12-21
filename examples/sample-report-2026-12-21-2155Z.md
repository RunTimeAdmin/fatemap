# FateMap report

Probed 2026-12-21T21:55:15.774074Z from one location (unlabelled). 20 identity samples per endpoint, up to 8 cross-check rounds.

**Redundancy score: 70 / 100** (fatemap v0.1 heuristic; weights not yet validated)

- −12: shared backend node (largest overlap 30%)
- −1.2: shared network (largest overlap 5%)
- −10: dependency on a network with a known past incident
- −6.5: could not see behind 43% of samples

## In plain English

- publicnode and pocket returned the same node identity, but it did not turn up in publicnode's cross-check. Treat it as a lead, not a shared node.
- 2 of your 3 endpoints depend on AS395201 (ALLNODES - Allnodes Inc).
- official runs on AS20326 (TeraSwitch Networks), the network behind the 2026-08-12 incident.
- publicnode served the other calls we checked from different nodes than the ones getIdentity shows.
- Largest shared group: 2 of 3 endpoints (pocket, publicnode) depend on AS395201.

## Endpoints

| Endpoint | Node identity | Samples | Median latency | Node location (gossip) | Front door |
|---|---|---|---|---|---|
| official | `8KsLxSS7CEg6…` | 20/20 | 51 ms | 208.91.111.195  AS20326 TERASWITCH - TeraSwitch Networks Inc.  [CONFIRMED] | TERASWITCH - TeraSwitch Networks Inc. AS20326 |
| publicnode | `2r1F4iWqVcb8…` | 20/20 | 51 ms | not in public node list (hidden) | CLOUDFLARENET - Cloudflare, Inc. AS13335 (CDN front, origin hidden) |
| pocket | `EfsnUwscSxVS…` | 7/20 | 134 ms | 85.195.124.121  AS29066 VELIANET-AS velia.net Internetdienste GmbH  [STRONG] | HETZNER-AS Hetzner Online GmbH AS24940 |
| pocket | `2r1F4iWqVcb8…` | 6/20 | 148 ms | not in public node list (hidden) | HETZNER-AS Hetzner Online GmbH AS24940 |
| pocket | `2ZvUvrcPCxpq…` | 3/20 | 159 ms | 95.230.171.227  AS3269 ASN-IBSNAZ Telecom Italia S.p.A.  [STRONG] | HETZNER-AS Hetzner Online GmbH AS24940 |
| pocket | `7cGyogWtmSx5…` | 3/20 | 160 ms | 93.160.100.178  AS3292 TDC TDC Holding A/S  [STRONG] | HETZNER-AS Hetzner Online GmbH AS24940 |
| pocket | `8uPW9msN75rf…` | 1/20 | 242 ms | 70.40.186.125  AS395201 ALLNODES - Allnodes Inc  [STRONG] | HETZNER-AS Hetzner Online GmbH AS24940 |

## Findings

- **[CONFIRMED]** official depends on AS20326 (TeraSwitch Networks) for 100% of samples, the network behind the 2026-08-12 incident: Routing failure (default route leaked without attributes, spread by a route reflector). About 90 validators offline for about 33 minutes; 28.83% of staked SOL delinquent, about 4.5 points short of the 33.34% finality threshold.
- **[STRONG]** AS395201 (ALLNODES - Allnodes Inc) is a dependency of 2 endpoints. pocket: backend 5% of samples; publicnode: backend 100% of batched calls.
- **[STRONG]** publicnode names different nodes depending on how you ask. Plain getIdentity: 2r1F… 100% (not in the public node list). Batched getIdentity: 37D1… 50% (AS395201 ALLNODES - Allnodes Inc), DgRL… 50% (AS395201 ALLNODES - Allnodes Inc). Single minimumLedgerSlot reads matched these nodes: 37D1… 5, DgRL… 3 (of 8). Don't read its getIdentity shares as where your calls go.
- **[INFERRED]** publicnode, pocket returned the same node identity 2r1F… (share of getIdentity samples: publicnode 100%, pocket 30%). Same identity key means the same node, or one operator's fleet sharing a key. But the cross-check on publicnode was answered by other nodes, so this doesn't show that your other calls share a node.
- **[INFERRED]** official sent header x-rpc-node: pit186. A vendor hint, not proof.
- **[INFERRED]** publicnode sent header x-pn-region: ash. A vendor hint, not proof.
- **[INFERRED]** publicnode sent header x-pn-datacenter: ash1. A vendor hint, not proof.
- **[INFERRED]** pocket returned mixed software versions (4.4.1, 4.5.0): a pool of different nodes.
- **[INFO]** official's cross-check found no difference: 8 batched calls and 8 single reads fit the nodes getIdentity shows. A good sign, not proof.
- **[INFO]** pocket's front door is in AS24940 but its backends are in AS3269, AS3292, AS29066, AS395201. Front-door networks are not backend networks.
- **[OPAQUE]** 2r1F… (100% of publicnode) is not in the public node list; its hosting network is unknown.
- **[OPAQUE]** publicnode is behind a CDN (Cloudflare); origin hidden. The CDN's network is not the host.
- **[OPAQUE]** 2r1F… (30% of pocket) is not in the public node list; its hosting network is unknown.
- **[UNKNOWN]** Couldn't check whether pocket's other calls reach the nodes that answer getIdentity (batched calls failed: invalid request: invalid request: solana: missing or empty method field).

## What this can't see

- City-level overlap: geolocation was off for this run, so shared-metro checks were skipped.
- Which node serves every call you make. The cross-check tests batched getIdentity and minimumLedgerSlot; a provider can route sendTransaction, websockets or heavy reads somewhere else again.
- Nodes hidden from gossip, and origins behind CDNs.
- Upstream carriers, power and buildings shared across different networks.
- Other regions: results are from one vantage point.

Labels: CONFIRMED = direct evidence; STRONG = solid indirect evidence; INFERRED = hint only; OPAQUE/UNKNOWN = could not see. A good score means no shared fate was found, not that none exists.
