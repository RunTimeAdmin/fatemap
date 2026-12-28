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
pipx install fatemap        # or, inside a venv: pip install fatemap
fatemap --version
```

With Docker:

```bash
git clone https://github.com/RunTimeAdmin/fatemap && cd fatemap
docker build -t fatemap .
# --user lets it write the snapshot; pass each key variable with -e
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" -e HELIUS_URL fatemap probe --config endpoints.yaml
```

## Quick start

**1. Get the example config.** It runs as it is, against three free public endpoints.

```bash
# Windows PowerShell: type curl.exe instead of curl
curl -o endpoints.yaml https://raw.githubusercontent.com/RunTimeAdmin/fatemap/main/endpoints.example.yaml
```

**2. List your own endpoints in it.** Use the URLs you use in production, because free and paid endpoints often route differently. Keep keys in environment variables:

```yaml
endpoints:
  - name: helius
    url: ${HELIUS_URL}
  - name: publicnode
    url: https://solana-rpc.publicnode.com

# optional: also report how much of each backup depends on the same things as your primary
failover:
  primary: helius
  backups: [publicnode]
```

**3. Probe, then make a report you can share.**

```bash
fatemap probe --config endpoints.yaml
fatemap report --out report.md
```

Running it for a trading desk or validator team? The one-page [desk runbook](https://github.com/RunTimeAdmin/fatemap/blob/main/docs/desk-runbook.md) walks through it in about 15 minutes.

## Commands

| Command | What it does |
|---|---|
| `fatemap probe --config endpoints.yaml` | Checks every endpoint once, prints the findings and saves a snapshot. `--samples 100` looks harder. |
| `fatemap report --out report.md` | Turns the newest snapshot in this folder into a report. `--snapshot FILE` picks another one; `--format` takes `md`, `html` or `json`. |
| `fatemap diff old.json new.json` | Shows what changed between two snapshots. |
| `fatemap watch --config endpoints.yaml --every 6h` | Repeats the probe and prints changes to the terminal. |

Add `--help` to any of them for the full list of options. The [example config](https://github.com/RunTimeAdmin/fatemap/blob/main/endpoints.example.yaml) explains every setting.

## Example output

Trimmed from a live run against three free public endpoints on Dec 21, 2026 ([full report](https://github.com/RunTimeAdmin/fatemap/blob/main/examples/sample-report-2026-12-21-2155Z.md)):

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

Here, `publicnode` and `pocket` returned the same node identity. On its own that looks like a shared node. The cross-check shows other nodes answering for `publicnode`, so FateMap reports it as a lead (INFERRED) and not as confirmed.

## Reading the results

| Label | Meaning |
|---|---|
| CONFIRMED | Direct evidence, e.g. two endpoints returned the same node identity and no cross-check contradicts it. |
| STRONG | Solid indirect evidence, e.g. the node's advertised gossip IP maps to an ASN. |
| INFERRED | A hint, e.g. a vendor header naming a datacenter, city-level geolocation, or a shared node identity the cross-check contradicts. |
| OPAQUE / UNKNOWN | FateMap couldn't see behind it, or it refused to answer. Never read this as "safe". |

To get a result you can rely on:

- **Run it more than once.** Providers rotate their nodes, so one run can miss an overlap. Repeat it a few hours apart, or raise `--samples`.
- **Run it from where your systems run.** Each probe sees the network from one location, and providers can route other regions differently.
- **A shared node means a shared identity.** That's the same machine, or one operator's machines using one key. Either way, they can fail together.
- **It covers read calls.** The results don't show where `sendTransaction` or websocket traffic goes. Shared power, buildings or carriers behind two different networks don't show up either.
- **The node and validator lists come from your own endpoints.** Set `cluster_source` to the one you trust most, and it's asked first.

### The cross-check

Some providers answer `getIdentity` from one node and your other calls from another. So between the `getIdentity` samples, FateMap also sends:

1. A **batch** of `getIdentity` + `minimumLedgerSlot`: which node answers now, and what is the oldest slot it still stores?
2. A **single** `minimumLedgerSlot`: an ordinary read. The value differs from node to node, so it works as a fingerprint for the node that served it.

| Result | What it means |
|---|---|
| `differs` | Other nodes answered than plain `getIdentity` shows, by more than luck explains. The finding names them and their networks. Don't read that endpoint's `getIdentity` shares as where your calls go. |
| `no_difference` | No difference seen. A good sign, not proof: a provider that always gives the same fixed answer looks like this too. |
| `partial` | Batched `getIdentity` agrees, but `minimumLedgerSlot` gave too little to compare. Reported as UNKNOWN. |
| `too_few` | Not enough answers to tell. Raise `--samples`. |
| `unavailable` | The provider refuses batches. Reported as "couldn't check", never as a pass. |

Nodes found only by the cross-check count like any other: if two endpoints name the same one, that's a shared node. If two endpoints share an identity but the cross-check on one of them is answered by other nodes, the finding drops from CONFIRMED to INFERRED. It still costs points and still exits 1. If two endpoints share only a fingerprint, that's an INFERRED hint that doesn't affect the score.

**When the answer is a validator.** Some providers put one fixed name, such as their own staked validator, on every `getIdentity` answer. Validators and RPC nodes are usually separate machines, so FateMap flags this and counts the endpoint as one it couldn't see behind, unless the endpoint's DNS address is the validator's own.

### Scoring

The score is a rule of thumb. Its weights are judgment calls, not measured failure rates, so act on the findings first and use the number to compare your own setups. It starts at 100 and subtracts:

- up to **40** for a shared backend node, scaled by how much the endpoints overlap;
- up to **25** for a shared network (ASN) through *different* nodes or through front doors (CDN or gateway), scaled the same way. A front door carries every request, so it counts as 100%. To leave front doors out, set `count_front_door: false`;
- **10** for backends in one metro but different networks (only when a city lookup is on);
- **10** for depending on a network with a [known past incident](https://github.com/RunTimeAdmin/fatemap/blob/main/src/fatemap/data/incidents.yaml). To use your own list, set `known_incident_asns`;
- up to **15** for what FateMap couldn't see (the average hidden share of samples).

The deductions are printed next to the score, which never goes below 0. There's no score unless at least two endpoints answered, because redundancy needs two of something.

## Exit codes (for CI)

| Code | Meaning |
|---|---|
| 0 | No shared fate at the level you set. |
| 1 | Shared fate found at that level. |
| 2 | Couldn't complete: config error, unreadable snapshot, every endpoint failed, or output refused because a secret would have leaked. |
| 3 | Partial: nothing shared among what FateMap could see, but some endpoints were UNKNOWN, OPAQUE or only partly visible. |

Set the level with `--fail-on` or `policy.fail_on`. The default, `confirmed_shared_node`, ignores shared networks, so two providers on one ASN still exit 0. Use `shared_asn` to fail on those too:

```bash
fatemap probe --config endpoints.yaml --fail-on shared_asn
```

`fatemap diff` and `fatemap watch` use `0` for no drift, `1` for drift and `2` for couldn't complete.

## Watching for changes

Drift means an endpoint stopped or started answering, its mix of nodes changed, a node moved network, a front door changed, or a shared-fate finding appeared or cleared.

A node mix counts as changed only if it moved by 10 percentage points or more **and** by more than sampling luck explains. Smaller differences are listed under "Not counted as drift". Some providers rotate through a large pool within minutes, so a changed mix can be normal for them. Compare several runs before you act on one.

More samples catch smaller changes. With 20 samples, a node going from 20% to 5% of answers almost always goes unnoticed. With 100, it's caught about two times in three.

`watch` keeps going when a run fails: it prints the error and tries again at the next interval. Stop it with Ctrl+C, or use `--iterations N`. It then exits `2` if the last run failed, `1` if any run found drift, and `0` otherwise. It prints to the terminal only. To get alerts, run `probe` or `diff` from your own scheduler and act on the exit code.

## City lookups (optional)

FateMap finds networks with RIPEstat and Team Cymru. City lookups, and the shared-metro check that needs them, are off unless you turn them on:

- `--geo path/to/geo.csv`: a local file with rows of `network,city,country`, e.g. `208.91.111.0/24,Pittsburgh,US`. Nothing leaves your machine. The most specific network wins.
- `--geo ipapi`: uses ip-api.com. The free tier is **for non-commercial use only**, unencrypted, and limited to 45 requests a minute.

## Privacy and safety

- **It runs on your machine.** Only the lookups below leave it.
- **Read-only calls:** `getIdentity`, `getVersion`, `getSlot`, `getClusterNodes`, `getVoteAccounts`, `minimumLedgerSlot`. No transactions, no wallets.
- **Third parties see IP addresses and hostnames, never URLs or keys.** RIPEstat, Team Cymru (over DNS-over-HTTPS) and Cloudflare/Google DNS-over-HTTPS receive the IPs and hostnames being looked up. Set `dns: system` to keep hostnames on your own resolver.
- **Keys are masked.** URL paths, query strings, logins and auth headers are masked in logs, snapshots and reports. Values of 4 characters or more that come from environment variables are scrubbed wherever they appear. If one survives, FateMap refuses to write the file. Add other sensitive response headers to `redact_headers`. Setting `redact: false` turns the masking and that check off for `probe` and `watch`.
- **Reports are made to share, snapshots aren't.** Reports show endpoint names, not hosts, unless you pass `--show-hosts`. They do include vendor IP addresses, because those are the evidence. Snapshots hold your hostnames, so they're readable only by you (on Windows, the folder's permissions apply).
- **It's polite.** About 50 calls per endpoint, 600 ms apart, with backoff on rate limits. If a provider allows fewer calls, raise `--interval-ms`. `cross_check: 0` skips the cross-check. Requests identify themselves as `fatemap/<version>`; set `User-Agent` under an endpoint's `headers` to change that.
- **Replies aren't trusted.** Provider text and snapshots are size-limited and cleaned, so a reply can't forge a finding or load an image in your report.

## How it's built

![FateMap's modules. config.py feeds probe.py, which runs the layers. Every Solana call goes through rpc.py, and all HTTP goes through fetch.py. The results go to graph.py for findings and a score, then into a snapshot that report.py and the diff read. redact.py guards the snapshot and the reports.](https://raw.githubusercontent.com/RunTimeAdmin/fatemap/main/docs/architecture.svg)

*Orange is the path your data takes. Blue dashes are helpers. The code is in `src/fatemap/`, and `cli.py` is the way in: `probe` runs the whole path, `report` and `diff` start from saved snapshots, and `watch` repeats a probe and a diff.*

## Development

```bash
git clone https://github.com/RunTimeAdmin/fatemap && cd fatemap
python3 -m venv .venv && . .venv/bin/activate    # Windows: py -m venv .venv; .venv\Scripts\activate
pip install -e ".[dev]"
pytest                          # offline
FATEMAP_LIVE=1 pytest -m live   # calls real public endpoints
```

Questions and bug reports are welcome in [Issues](https://github.com/RunTimeAdmin/fatemap/issues).

## License

FateMap is licensed under the [Apache License 2.0](https://github.com/RunTimeAdmin/fatemap/blob/main/LICENSE). See [NOTICE](https://github.com/RunTimeAdmin/fatemap/blob/main/NOTICE).
