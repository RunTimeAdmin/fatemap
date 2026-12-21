# FateMap report

Probed 2026-12-21T18:39:23.320255Z from cloud build box. 20 identity samples per endpoint.

**Redundancy score: 85 / 100** (fatemap v0.1 heuristic, weights not yet validated)

- −10: dependency on a network with a known past incident
- −5: could not see behind 33% of endpoint traffic

## In plain English

- official runs on AS20326 (TeraSwitch Networks), the network behind the 2026-08-12 incident.
- 1 endpoint hides its backend: publicnode.

## Endpoints

| Endpoint | Node identity | Samples | Node location (gossip) | Front door |
|---|---|---|---|---|
| official | `8KsLxSS7CEg6…` | 20/20 | 208.91.111.195  AS20326 TERASWITCH - TeraSwitch Networks Inc.  US  [CONFIRMED] | TERASWITCH - TeraSwitch Networks Inc. AS20326 |
| publicnode | `2r1F4iWqVcb8…` | 20/20 | not in public node list (hidden) | CLOUDFLARENET - Cloudflare, Inc. AS13335 (CDN front, origin hidden) |
| pocket | `EfsnUwscSxVS…` | 10/20 | 85.195.124.121  AS29066 VELIANET-AS velia.net Internetdienste GmbH  DE  [STRONG] | HETZNER-AS Hetzner Online GmbH AS24940 |
| pocket | `2ZvUvrcPCxpq…` | 8/20 | 95.230.171.227  AS3269 ASN-IBSNAZ Telecom Italia S.p.A.  IT  [STRONG] | HETZNER-AS Hetzner Online GmbH AS24940 |
| pocket | `7cGyogWtmSx5…` | 2/20 | 93.160.100.178  AS3292 TDC TDC Holding A/S  DK  [STRONG] | HETZNER-AS Hetzner Online GmbH AS24940 |

## Findings

- **[CONFIRMED]** official depends on AS20326 (TeraSwitch Networks) for 100% of samples, the network behind the 2026-08-12 incident: Routing failure (default route leaked without attributes, spread by a route reflector). About 90 validators offline for about 33 minutes; 28.83% of staked SOL delinquent, about 4.5 points short of the 33.34% finality threshold.
- **[INFERRED]** official sent header x-rpc-node: pit186. A vendor hint, not proof.
- **[INFERRED]** publicnode sent header x-pn-region: ash. A vendor hint, not proof.
- **[INFERRED]** publicnode sent header x-pn-datacenter: ash1. A vendor hint, not proof.
- **[INFERRED]** pocket returned mixed software versions (4.4.1, 4.5.0): a pool of different nodes.
- **[INFO]** pocket's front door is in AS24940 but its backends are in AS3269, AS3292, AS29066. Front-door networks are not backend networks.
- **[OPAQUE]** 2r1F… (100% of publicnode) is not in the public node list; its hosting network is unknown.
- **[OPAQUE]** publicnode is behind a CDN (Cloudflare); origin hidden. The CDN's network is not the host.

## Failover exposure

Primary: publicnode

- pocket: 0% of traffic on a node the primary uses; 0% on a network the primary depends on (VISIBLE).
- official: 0% of traffic on a node the primary uses; 0% on a network the primary depends on (VISIBLE).

## What this can't see

- City-level overlap: geolocation was off for this run, so shared-metro checks were skipped.
- Nodes hidden from gossip, and origins behind CDNs.
- Upstream carriers, power and buildings shared across different networks.
- Other regions: results are from one vantage point.

Labels: CONFIRMED = direct evidence; STRONG = solid indirect evidence; INFERRED = hint only; OPAQUE/UNKNOWN = could not see. A good score means no shared fate was found, not that none exists.
