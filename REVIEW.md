# Review of BUILD12-21.md, and where v0.1 departs from it

The plan is sound and buildable. The core trick (getIdentity, then getClusterNodes, then IP to ASN) holds up, and the fixtures built from the Dec 21 probe reproduce every finding in the doc. Below are the premises I re-tested, what broke, and what I changed. Each change is covered by a test.

## Premises that needed fixing

**1. "Same identity = same node" is slightly too strong.**
An identity is a keypair, not a machine. A node that is hidden from gossip (like `2r1F…`) can't trip Agave's duplicate-instance check, so an operator could run a fleet behind one key. A Pocket supplier could also simply proxy to PublicNode. Either way the shared fate is real, so the finding stays CONFIRMED, but the wording now says "the same node, or one operator's fleet sharing a key." Don't claim "same server" in marketing.

**2. Front doors are in series with backends, so they count.**
The doc says to score on backends when known. But a request fails if the front door fails *or* the backend fails. Pocket's Hetzner gateway is a single point of failure for Pocket no matter where its backends sit, and two vendors behind Cloudflare go down together in a Cloudflare outage. v0.1 counts shared front-door networks as shared fate. It's one switch (`policy.count_front_door`) if you disagree.

**3. AWS, Google and Azure are not "CDN ASNs."**
The doc's list includes AS16509 and AS15169. Plenty of RPC origins run on EC2 and GCP, so treating those ASNs as CDN would hide real hosts. The data file now splits pure CDNs (Cloudflare, Fastly, Akamai…) from mixed clouds, which only count as CDN when a header or CNAME agrees (for example `x-amz-cf-id`).

**4. The score double-charged one fact.**
A shared node implies a shared ASN and a shared metro. Under the doc's rules, two endpoints on one node lose 40 + 25 + 10. Now the ASN deduction fires only for *different* nodes (or front doors) in one network, and the metro deduction only for pairs not already sharing an ASN.

**5. Refused endpoints were being counted as shared fate.**
dRPC refused every request but sits behind Cloudflare, so it "shared" Cloudflare with PublicNode and cost 25 points. A vendor that doesn't answer isn't part of your live redundancy. Shared-network checks now use only endpoints that answered. Refused ones still cost points under "unknown coverage."

**6. Unknown coverage is weighted by traffic share.**
The doc subtracts by count of OPAQUE/UNKNOWN endpoints. Pocket is 80% visible and 20% hidden, which a yes/no count can't express. v0.1 averages the hidden share across endpoints.

With those rules, the Dec 21 scenario computes to **72/100** (the doc's mock-up showed a placeholder 62): −8 shared node (20% overlap), −10 TeraSwitch incident network, −10.5 for not seeing 70% of traffic.

## Risks to settle before charging money

- **ip-api's free tier is non-commercial and HTTP-only.** Fine for a free CLI. For paid tiers, switch city lookups to a licensed source or a local database (the planned `--offline-asn`). The HTTP call also sends IPs in cleartext.
- **No license chosen.** LICENSE says "all rights reserved" until you pick one. The plan says the CLI is open-source, so Apache-2.0 or MIT are the usual picks.
- **Live probing isn't verified from this build box.** Its network allowlist blocks Solana RPC hosts, RIPEstat and DoH. Everything is tested offline against fixtures shaped like the Dec 21 responses (synthetic, not byte-for-byte recordings). The live smoke test (`SFM_LIVE=1 pytest -m live`) still has to run on a machine with normal internet.

## Smaller calls I made

- Data files live in `src/sfm/data/` (not top-level `data/`) so `pip install` ships them.
- `sfm diff` exits 1 when there's drift, 0 when not (the doc didn't define it).
- `sfm watch` is a basic loop that prints and saves drift. No webhooks yet, as the doc allowed.
- Output fails closed: if a configured secret survives into any rendered report or snapshot, the tool raises instead of writing it.
- Ordinary URL path words like `/public` are not treated as secrets (an early version scrubbed "public" out of "publicnode").
- The doc's label table says "four labels" but lists five. Cosmetic.
