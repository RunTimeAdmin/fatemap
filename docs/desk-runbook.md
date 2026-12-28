# FateMap desk runbook (one page)

Find out whether your "independent" RPC providers would fail together. About 15 minutes. Everything runs on your machine. It covers Solana in full. On Ethereum, Base and other EVM chains it checks shared networks, but it can't show which node answers.

**What leaves your machine:** read-only JSON-RPC calls to *your own* endpoints (`getIdentity`, `getVersion`, `getSlot`, `getClusterNodes`, `getVoteAccounts`, `minimumLedgerSlot`; on EVM `eth_chainId`, `eth_blockNumber`, `eth_syncing`, `web3_clientVersion`; on a Solana websocket, if you list one, `slotSubscribe` and `slotUnsubscribe`); IP addresses sent to RIPEstat and Team Cymru for network (ASN) lookups; and your endpoint **hostnames** sent to Cloudflare and Google DNS-over-HTTPS to resolve them. Never your URL paths, query strings, API keys or headers. No transactions, no wallets.
If your hostnames are themselves sensitive (a dedicated-node hostname, say), set `dns: system` in the config so lookups use your own resolver.

## 1. Install (Python 3.11+ or Docker)

```bash
mkdir fatemap && cd fatemap
python3 -m venv .venv && . .venv/bin/activate
pip install fatemap
fatemap --version
```

Windows PowerShell: `py -m venv .venv; .venv\Scripts\Activate.ps1`, then the same `pip install fatemap`. (If you use pipx, `pipx install fatemap` replaces the venv.) To check websockets too, install `'fatemap[ws]'` instead of `fatemap`.

Docker instead: `git clone https://github.com/RunTimeAdmin/fatemap && cd fatemap && docker build -t fatemap .`, then in the steps below replace `fatemap` with
`docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" -e HELIUS_URL fatemap` (one `-e` per key variable; on Windows leave out `--user ...`).

## 2. List your endpoints (keys stay in env vars)

```bash
curl -o endpoints.yaml https://raw.githubusercontent.com/RunTimeAdmin/fatemap/main/endpoints.example.yaml   # PowerShell: curl.exe
export HELIUS_URL='https://mainnet.helius-rpc.com/?api-key=...'   # example
# PowerShell: $env:HELIUS_URL = 'https://mainnet.helius-rpc.com/?api-key=...'
```

Edit `endpoints.yaml`: one entry per endpoint you actually use in production, with a plain name, and `url: ${ENV_VAR}` for anything with a key. Uncomment `failover:` and fill it in with your real primary and backup order: that's what turns findings into "your backup lands on your primary's node." Use paid URLs, not the free public ones; they route differently.

Two optional settings per endpoint:

- `chain: ethereum` (or `base`, `arbitrum`, `bnb`) for an EVM endpoint. Without it, the endpoint is treated as Solana. Each chain is judged on its own.
- `ws_url: ${ENV_VAR}` to also check the websocket: does it answer, how fast, and on whose network.

## 3. Probe (run it twice)

```bash
fatemap probe --config endpoints.yaml --samples 20
```

Run it again a few hours later, or from a second region if you have one. Pools change, so one run can miss an overlap. `fatemap diff` ignores differences that sampling luck could explain; use `--samples 100` to catch smaller changes. Default pacing is polite (600 ms between calls, backoff on 429) and the request count is printed.

Exit code: `0` no shared node, `1` shared node found, `2` couldn't run, `3` partial (some endpoints opaque or refused). A shared *network* doesn't change the exit code unless you set `fail_on: shared_asn`, so read the findings too. EVM endpoints never give `0`, because nothing there names the node: a run with nothing shared exits `3`.

## 4. Read it

| Label | Means |
|---|---|
| CONFIRMED | Direct evidence: two endpoints returned the same node identity and no cross-check contradicts it, or an endpoint's DNS address is its node's own address. |
| STRONG | A node's advertised IP maps to a hosting network (ASN). |
| INFERRED | A hint: vendor header, city lookup, or a shared node identity the cross-check contradicts. |
| OPAQUE / UNKNOWN | Couldn't see behind it (CDN, hidden node) or it refused. Never means "safe." |

Some providers answer `getIdentity` from a different node than the one serving your other calls. FateMap cross-checks for that and says so ("names different nodes depending on how you ask"). If a provider refuses batched calls, or half the check gives nothing to compare, it says so instead of passing it. Some name their own staked validator every time; FateMap flags that, because it may be a fixed answer and not the node serving you. A shared node means the same identity came back, not that a set share of your traffic lands there.

The score (0 to 100) is a v0.1 heuristic with untested weights, and there is none unless at least two endpoints answered. The findings matter more than the number.

## 5. Make a shareable copy (optional)

`report` uses the newest snapshot in the folder (or pass `--snapshot FILE`). For `diff`, use the file names printed at the end of each probe.

```bash
fatemap report --out report.md --config endpoints.yaml
fatemap diff first-snapshot.json second-snapshot.json
```

The report shows your endpoint names, not hosts, and scrubs every value pulled from your env vars. **Read it before you send it anywhere.** You don't have to share it; the feedback form is enough.

## 6. Tell us what happened

Fill in the four-question feedback form we sent you. Five minutes.

Trouble? `fatemap probe ... --quiet` for less noise.

Questions: David Cooper, CCIE #14019 · https://runtimeadmin.com · X [@defiauditccie](https://x.com/defiauditccie)
