# Review of BUILD12-21.md (FateMap, formerly Shared Failure Map), and where v0.1 departs from it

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
dRPC refused every request but sits behind Cloudflare, so it "shared" Cloudflare with PublicNode and cost 25 points. A vendor that doesn't answer isn't part of your live redundancy. Shared-network checks now use only endpoints that answered. Refused ones still cost points under "unknown coverage." Since Dec 22 the known-incident penalty follows the same rule: a refused endpoint whose front door is on an incident network still gets the finding, but not the 10 points.

**6. Unknown coverage is weighted by traffic share.**
The doc subtracts by count of OPAQUE/UNKNOWN endpoints. Pocket is 80% visible and 20% hidden, which a yes/no count can't express. v0.1 averages the hidden share across endpoints.

**7. `getIdentity` doesn't always name the node that serves you (found in the end-to-end audit).**
PublicNode answers single `getIdentity` calls from `2r1F…` but serves batches and `minimumLedgerSlot` from two other nodes that are in gossip. The core trick shows which identity an endpoint returns, not where its traffic goes. Reports now say "getIdentity samples" instead of "traffic". FateMap now cross-checks with batched `getIdentity` and `minimumLedgerSlot` as a node fingerprint (see README, "The cross-check"). On its first live run it placed PublicNode's serving nodes on AS395201 (Allnodes), a network plain `getIdentity` could not see.

**8. A score with one working endpoint meant nothing, and drift was mostly noise.**
One endpoint scored 100, and none answering scored 85. Now there is no score below two working endpoints. Comparing two draws from the same unchanged pool reported drift 97% of the time at 20 samples; it now takes a change bigger than sampling luck explains, and that false alarm rate measures under 1%.

**9. The shared-network penalty was all or nothing.**
Any shared network cost 25 points, even at 8% overlap, so three live runs of one unchanged setup scored 60, 59 and 78. It now scales with overlap, like the shared-node penalty.

**10. A fixed validator name was scored as a node we could see (found in the Dec 22 audit).**
FateMap flagged the fixed name and said its address isn't where your calls go, then gave full visibility credit for that address. An endpoint like that could reach 100 and exit 0. It now counts as hidden. The keyed Dec 21 run (Helius, Alchemy, official) goes from 65 to 60, and its exit code from 0 to 3. Its findings don't change.

With those rules, the Dec 21 scenario computes to **72/100** (the doc's mock-up showed a placeholder 62): −8 shared node (20% overlap), −10 TeraSwitch incident network, −10.5 for not seeing 70% of traffic.

## Risks to settle before charging money

- **ip-api is now opt-in.** Its free tier is non-commercial and plain HTTP, so geolocation is off by default (`defaults.geo: "off"`). Users can supply a local CSV (`--geo file.csv`) or opt in with `--geo ipapi`. With geo off, the shared-metro check is skipped and reports say so. Paid tiers should ship a licensed geo source.
- **License:** Apache-2.0 for the free CLI (decided Dec 21). Paid pieces (scheduled watch, alerts, multi-region) are meant to live in a separate private repo under commercial terms.
- **Live probing was verified on Dec 21** against the official endpoint, PublicNode and Pocket (see `examples/`). Unit tests still run offline against synthetic fixtures shaped like those responses. ip-api (plain HTTP) was blocked by that box's proxy, so city came back blank there; the tool degraded as designed.

## Smaller calls I made

- Data files live in `src/fatemap/data/` (not top-level `data/`) so `pip install` ships them.
- `fatemap diff` exits 1 when there's drift, 0 when not (the doc didn't define it).
- `fatemap watch` stays bare-bones in the Apache-2.0 repo: it prints drift to the terminal and keeps the last snapshot. Webhooks and alert integrations are deliberately left out; they belong to the paid tier.
- Output fails closed: if a configured secret survives into any rendered report or snapshot, the tool raises instead of writing it.
- Ordinary URL path words like `/public` are not treated as secrets (an early version scrubbed "public" out of "publicnode").
- The doc's label table says "four labels" but lists five. Cosmetic.
