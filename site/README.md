# fatemap.dev landing page

One static page, no build step, no scripts, no third-party fonts or trackers.

- `index.html`: the page (inline CSS).
- `og.png`: 1280x640 social preview image, used for Open Graph/Twitter cards and as the GitHub social preview.

Preview locally: open `index.html` in a browser.

The GitHub links point at `RunTimeAdmin/fatemap`, which is private for now. They 404 for visitors until the repo is public.

## Repo settings (paste into GitHub)

**About > Description** (≤350 chars):

> Find which of your "independent" Solana RPC providers would fail together. Self-hosted CLI: maps endpoints to node identities and hosting networks (ASNs). Apache-2.0.

**About > Website:** `https://fatemap.dev`

**About > Topics:**

`solana` `solana-rpc` `rpc` `redundancy` `resilience` `shared-fate` `asn` `bgp` `network-monitoring` `infrastructure` `sre` `cli` `python` `self-hosted`

**Settings > General > Social preview:** upload `site/og.png`.

**Social share text** (for posts that link the site or repo):

> Three RPC vendors isn't redundancy if they land on the same node. FateMap is a free, self-hosted CLI that asks each Solana RPC endpoint which node is answering and which network it lives in, then shows which providers would fail together. Apache-2.0. fatemap.dev
