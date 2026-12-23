# FateMap

*A shared-failure map for Solana RPC.*

You pay three RPC vendors and call it redundancy. But which machine actually answers each endpoint, and whose network is it sitting in?

`fatemap` asks every endpoint which node is answering (`getIdentity`), finds that node in Solana's public node list (`getClusterNodes`), and maps the addresses to hosting networks. It also asks two other ways, because some providers answer `getIdentity` from one node and everything else from another. Then it tells you which of your "independent" providers would fail together.

On August 12, 2026, a routing failure at one hosting network (TeraSwitch, AS20326) took 28.83% of staked SOL offline for about 33 minutes. If your RPC providers all lean on one network like that, you want to know before the next one.

![How FateMap works: three vendors traced through front doors, node identities and gossip addresses to two hosting networks. The primary and Backup 1 share a node and a network, so they fail together.](https://raw.githubusercontent.com/RunTimeAdmin/fatemap/main/site/how-it-works.svg)

*Invented example. [fatemap.dev](https://fatemap.dev/#how) has a 3D version you can turn and break.*

## Install

Needs Python 3.11 or newer.

```bash
pipx install fatemap        # keeps it in its own environment; or, inside a venv: pip install fatemap
fatemap --version
```

From source, or with Docker:

```bash
git clone https://github.com/RunTimeAdmin/fatemap && cd fatemap
python3 -m venv .venv && . .venv/bin/activate    # Windows: py -m venv .venv; .venv\Scripts\activate
pip install .
# or Docker. --user lets it write the snapshot; pass each key variable with -e.
docker build -t fatemap .
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" -e HELIUS_URL fatemap probe --config endpoints.yaml
```

## Use

Running it for a trading desk or validator team? Start with the one-page [desk runbook](https://github.com/RunTimeAdmin/fatemap/blob/main/docs/desk-runbook.md).

```bash
# get the example config (Windows PowerShell: type curl.exe instead of curl)
curl -o endpoints.yaml https://raw.githubusercontent.com/RunTimeAdmin/fatemap/main/endpoints.example.yaml
# edit endpoints.yaml: list your endpoints, and put keys in env vars, not in the file
fatemap probe --config endpoints.yaml --samples 20
fatemap report --out report.md               # uses the newest snapshot in this folder; or --snapshot FILE
fatemap diff old.json new.json
fatemap watch --config endpoints.yaml --every 6h   # prints drift to the terminal
```

### City lookups (off by default)

`fatemap` finds networks (ASNs) with RIPEstat and Team Cymru. City-level geolocation is **off** unless you turn it on, so the shared-metro check is skipped by default:

- `--geo path/to/geo.csv` (or `defaults.geo: path`): a local file, rows of `network,city,country`, e.g. `208.91.111.0/24,Pittsburgh,US`. Nothing leaves your machine. Longest prefix wins.
- `--geo ipapi`: uses ip-api.com. Its free tier is **non-commercial only**, plain HTTP (the IPs go out unencrypted) and limited to 45 requests a minute. Fine for a personal check; don't use it for commercial work without a paid ip-api plan.

Example output, trimmed from a live run against three free public endpoints on Dec 21, 2026 ([full report](https://github.com/RunTimeAdmin/fatemap/blob/main/examples/sample-report-2026-12-21-2155Z.md)):

```
FINDINGS
  [CONFIRMED] official depends on AS20326 (TeraSwitch Networks) for 100% of samples, the network
              behind the 2026-08-12 incident.
  [STRONG]    publicnode names different nodes depending on how you ask. Plain getIdentity: 2r1F…
              100% (not in the public node list). Batched getIdentity: 37D1… 50% (AS395201 ALLNODES),
              DgRL… 50% (AS395201 ALLNODES). [...] Don't read its getIdentity shares as where your
              calls go.
  [STRONG]    AS395201 (ALLNODES) is a dependency of 2 endpoints. pocket: backend 5% of samples;
              publicnode: backend 100% of batched calls.
  [INFERRED]  publicnode, pocket returned the same node identity 2r1F… (share of getIdentity samples:
              publicnode 100%, pocket 30%). [...] But the cross-check on publicnode was answered by
              other nodes, so this doesn't show that your other calls share a node.
  [UNKNOWN]   Couldn't check whether pocket's other calls reach the nodes that answer getIdentity
              (batched calls failed: invalid request [...]).

Redundancy score: 70 / 100  (fatemap v0.1 heuristic; weights not yet validated)
  -12   shared backend node (largest overlap 30%)
  -1.2  shared network (largest overlap 5%)
  -10   dependency on a network with a known past incident
  -6.5  could not see behind 43% of samples
```

The INFERRED line is why the cross-check exists. Without it, you'd read this as "Pocket lands on PublicNode's node". The identity did match, so the finding stays and still costs points, but as a lead and not a confirmed shared node.

## The cross-check

In between the `getIdentity` samples, FateMap asks two more questions:

1. A **batch** of `getIdentity` + `minimumLedgerSlot`: which node answers now, and what is the oldest slot it still stores?
2. A **single** `minimumLedgerSlot`: an ordinary read. The value differs from node to node, so it works as a fingerprint for the node that served it.

| Result | What it means |
|---|---|
| `differs` | The batches or the single read came from different nodes than plain `getIdentity` shows, by more than luck explains. You get a STRONG finding that names the nodes and their networks. Don't read that endpoint's `getIdentity` shares as where your calls go. |
| `no_difference` | No difference seen, and the report says so. Good sign, not proof: a provider that always gives the same fixed answer passes too. |
| `partial` | Batched `getIdentity` agrees, but `minimumLedgerSlot` gave too little to compare (Helius did this on Dec 21, 2026). Reported as UNKNOWN, because a fixed answer would pass the first half. |
| `too_few` | Not enough answers to tell. Raise `--samples`. |
| `unavailable` | The provider refuses batches (Pocket does). Reported as "couldn't check", never as a pass. |

Nodes found only by the cross-check are located like any other. If two endpoints name the same one, that's a shared node, and it counts toward the score and the exit code. If two endpoints share an identity but the cross-check on one of them is answered by other nodes, the finding drops from CONFIRMED to INFERRED. It still costs points and still exits 1, because a node in common is worth a look. If two endpoints only share a fingerprint, that's an INFERRED hint and doesn't affect the score: two nodes built from one snapshot can match.

**When the answer is a validator.** A provider can put a fixed name on every `getIdentity` answer. On Dec 21, 2026, a keyed Helius endpoint named Helius's own validator every time: `HEL1US…`, about 16 million SOL staked. Validators and RPC nodes are usually separate machines, so FateMap reads the staked validators from `getVoteAccounts` and flags an endpoint that names one of them on every answer. Its address is only a hint (INFERRED) about where your calls go, so the endpoint counts as one we couldn't see behind: it costs points and exits 3, unless its DNS address is the validator's own. The front door's network doesn't rely on it.

## Labels

| Label | Meaning |
|---|---|
| CONFIRMED | Direct evidence, e.g. two endpoints returned the same node identity and no cross-check contradicts it. |
| STRONG | Solid indirect evidence, e.g. the node's advertised gossip IP maps to an ASN. |
| INFERRED | A hint, e.g. a vendor header naming a datacenter, city-level geolocation, or a shared node identity the cross-check contradicts. |
| OPAQUE / UNKNOWN | We couldn't see behind it, or it refused us. Never reported as "safe." |

## Scoring (v0.1 heuristic)

Start at 100 and subtract:

- up to **40** for a shared backend node, scaled by overlap (sum of the smaller share for each shared node, using whichever way of asking overlaps most);
- up to **25** for a shared network (ASN) through *different* nodes or through front doors (CDN or gateway), scaled by overlap the same way. A front door carries every request, so it counts as 100%;
- **10** for backends in one metro but different networks (approximate; only when a city lookup is on);
- **10** for depending on a network with a past incident (`src/fatemap/data/incidents.yaml`). An endpoint that answered nothing still gets the finding, but costs none of these points;
- up to **15** for what we couldn't see (average hidden share of samples). An endpoint that names one fixed validator every time counts as hidden.

Floor at 0. **There is no score unless at least two endpoints answered**: redundancy needs two of something, and an earlier version gave a lone endpoint 100. The deductions are printed next to the score. Weights are untested guesses until real teams use it. See [REVIEW.md](https://github.com/RunTimeAdmin/fatemap/blob/main/REVIEW.md) for why these differ slightly from the original build plan.

## Exit codes (for CI)

| Code | Meaning |
|---|---|
| 0 | No shared fate at the `policy.fail_on` level. The default, `confirmed_shared_node`, ignores shared networks: two providers on one ASN still exit 0. Use `shared_asn` to fail on those. |
| 1 | Shared fate found at that level. |
| 2 | Couldn't complete: config error, unreadable snapshot, every endpoint failed, or output refused because a secret would have leaked. |
| 3 | Partial: nothing shared at that level among what we could see, but some endpoints were UNKNOWN, OPAQUE or only partly visible. |

`fatemap diff` and `fatemap watch` use the same codes differently: `0` no drift, `1` drift, `2` couldn't complete.

`watch` keeps going when a run fails: it prints the error and tries again at the next interval. Only a config it can't load at the start stops it. Ctrl+C is the normal way to end it. The exit code then, or after `--iterations`, is `2` if the last run failed (or none finished), `1` if any run found drift, and `0` otherwise.

Drift means an endpoint stopped or started answering, its mix of nodes changed, a node moved network, a front door changed, or a shared-fate finding appeared or cleared for a reason other than luck. A node mix counts as changed only if it moved by 10 percentage points or more **and** by more than sampling luck explains (a permutation test, with a 1% false-alarm budget per diff). Differences that could be luck are listed under "Not counted as drift".

That has a cost: small samples can't see small changes. In simulation, 20 samples almost never catch a node going from 20% to 5% of answers, and 100 samples catch it about two times in three. Use `--samples 100` if you care about moves that size.

## Privacy and safety

- **Self-hosted only.** Your endpoint list never leaves your machine.
- **Read-only calls:** `getIdentity`, `getVersion`, `getSlot`, `getClusterNodes`, `getVoteAccounts`, `minimumLedgerSlot`. No transactions, no wallets, no keys asked for.
- **Third parties see IP addresses and hostnames, never URLs or keys.** RIPEstat, Team Cymru (over DNS-over-HTTPS) and Cloudflare/Google DoH receive the IPs and hostnames being looked up. Set `dns: system` to keep hostnames on your own resolver. ip-api is contacted only if you opt in with `--geo ipapi`.
- **Redaction everywhere.** URL paths, query strings, userinfo and auth headers are masked in logs, snapshots and reports. Every value of 4 characters or more pulled from an env var is scrubbed wherever it appears, including provider error messages that echo it back. So are URL path parts of 8 characters or more, unless they're ordinary words like `mainnet-beta`, and the Basic login built from a `user:password@` URL. Name extra response headers in `redact_headers` and their values are never recorded. If a secret survives, the tool refuses to write the output. Setting `redact: false` turns off both the masking and that check for `probe` and `watch`, and the tool warns you when it does.
- Shareable reports show endpoint **names**, not hosts, unless you pass `--show-hosts`. Vendor IP addresses (front-door DNS answers, backend gossip IPs) stay in, because they are the evidence.
- Polite by default: 20 samples and up to 8 cross-check rounds (3 calls each), 600 ms apart, 15 s timeout, backoff on 429, stop after 3 failures (2 for the cross-check). About 50 calls per endpoint. Set `cross_check: 0` to skip the cross-check. The request count is printed. Requests identify themselves as `fatemap/<version>`; set `User-Agent` under an endpoint's `headers` to send something else to that provider.
- Snapshots hold your hostnames, so new ones are readable only by you (on Windows, the folder's permissions apply). So are reports made with `--show-hosts`.
- A reply can't use up your memory: 1 MB is the limit, 8 MB for the node and validator lists, counted after decompression.
- Provider text is treated as untrusted, and so are snapshots, which may come from someone else. Line breaks and terminal codes are stripped, and Markdown links, images and HTML are escaped, so a vendor's reply can't forge a finding or load an image in your report. A bare web address in an error message stays visible, and some viewers make it clickable.

## What it can't see

**Every call you make.** A provider can route `getIdentity` differently from the calls you trade on. On Dec 21, 2026, PublicNode answered every plain `getIdentity` from a node hidden from gossip (`2r1F…`), while batched `getIdentity` and single `minimumLedgerSlot` calls came from two other nodes that *are* in gossip. The cross-check (below) catches that case. It can't tell you where `sendTransaction`, websockets or heavy reads go.

**Whether the node list is honest.** The public node list and the staked-validator list each come from one of your own endpoints, the first that answers. A provider that lied there could put anyone's node on the wrong network. Set `cluster_source` to the endpoint you trust most; it's asked first.

Nodes hidden from gossip, origins behind CDNs, shared carriers/power/buildings across different ASNs, and other regions (one vantage point). Free endpoints often differ from paid ones; run it with your own URLs.

## Free CLI vs. paid tiers

This repository is the free, Apache-2.0 CLI: `probe`, `report`, `diff`, and a bare-bones `watch` that repeats probes and prints drift to your terminal. It has no webhooks and no alert integrations, and that's on purpose.

Scheduled monitoring with alerts (Slack, Discord, PagerDuty, webhooks), multi-region probes, and maintained incident data belong to the paid self-hosted tiers, which are not in this repository.

## How it's built

![FateMap's modules. config.py feeds probe.py, which runs the layers. Every Solana call goes through rpc.py, and all HTTP goes through fetch.py. The results go to graph.py for findings and a score, then into a snapshot that report.py and the diff read. redact.py guards the snapshot and the reports.](https://raw.githubusercontent.com/RunTimeAdmin/fatemap/main/docs/architecture.svg)

*Orange is the path your data takes. Blue dashes are helpers. The code is in `src/fatemap/`, and `cli.py` is the way in: `probe` runs the whole path, `report` and `diff` start from saved snapshots, and `watch` repeats a probe and a diff.*

## Development

```bash
pip install -e ".[dev]"
pytest                      # offline: fixtures + a mock internet
FATEMAP_LIVE=1 pytest -m live   # hits real public endpoints
```

## License

The CLI is licensed under the [Apache License 2.0](https://github.com/RunTimeAdmin/fatemap/blob/main/LICENSE). See [NOTICE](https://github.com/RunTimeAdmin/fatemap/blob/main/NOTICE).
