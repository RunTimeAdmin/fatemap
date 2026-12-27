# fatemap.dev landing page

One static page, no build step, no trackers, and nothing loaded from other sites.

- `index.html`: the page. `style.css` is its styling and `page.js` starts the 3D diagram.
- `.htaccess`: the start page and the security headers. Its Content-Security-Policy blocks inline scripts, inline styles and anything from another site, so keep new code and styling in files. Upload it last, after the files it applies to.
- `hero.js`: the "pick a backup" game at the top. The made-up example is the `WIRES` block.
- `outage.js`: the August 12 outage as 1,000 squares, each 0.1% of staked SOL.
- `fonts/archivo.woff2`: our own copy of Archivo (OFL, see `fonts/archivo-LICENSE.txt`). `.htaccess` needs `font-src 'self'` for it.
- `how.js`: the 3D "How it works" diagram. Plain JavaScript; the example it shows is a block of data at the top.
- `vendor/three.min.js`: our own copy of [three.js](https://threejs.org) 0.186.1 (MIT, see `vendor/three-LICENSE.txt`), cut down to the parts `how.js` uses.
- `how-it-works.svg`: the still version. The page shows it when a visitor prefers reduced motion or has no JavaScript or WebGL, and the main README uses it too.
- `og.png`: 1280x640 social preview image, used for Open Graph/Twitter cards and as the GitHub social preview.

Preview locally: run `python3 -m http.server` in this folder and open http://localhost:8000. Opening the file directly shows the still picture, because browsers block script modules on `file://`.

If `how.js` starts using another part of three.js, rebuild the vendor file. `entry.js` is one line, `export { ...every THREE name how.js uses } from "three"`:

```bash
npm install three@0.186.1 esbuild
npx esbuild entry.js --bundle --minify --format=esm --legal-comments=inline --outfile=vendor/three.min.js
```

**Hosting:** Hostinger (shared hosting, `domains/fatemap.dev/public_html`), DNS on Hostinger, SSL and HTTPS redirect on, Hostinger CDN on. Deployed 2026-12-21 by uploading `index.html`, `og.png` and `.htaccess` (sets `DirectoryIndex index.html` so the old `default.php` placeholder never wins). To update, re-upload the changed files (keep the `vendor/` folder) and clear the Hostinger cache.

The GitHub links point at `RunTimeAdmin/fatemap`, which is public.

## Repo settings (paste into GitHub)

**About > Description** (≤350 chars):

> Find which of your "independent" Solana RPC providers would fail together. Self-hosted CLI: maps endpoints to node identities and hosting networks (ASNs). Apache-2.0.

**About > Website:** `https://fatemap.dev`

**About > Topics:**

`solana` `solana-rpc` `rpc` `redundancy` `resilience` `shared-fate` `asn` `bgp` `network-monitoring` `infrastructure` `sre` `cli` `python` `self-hosted`

**Settings > General > Social preview:** upload `site/og.png`.

**Social share text** (for posts that link the site or repo):

> Three RPC vendors isn't redundancy if they land on the same node. FateMap is a free, self-hosted CLI that asks each Solana RPC endpoint which node is answering and which network it lives in, then shows which providers would fail together. Apache-2.0. fatemap.dev
