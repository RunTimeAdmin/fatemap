# fatemap.dev

The source of [fatemap.dev](https://fatemap.dev): one static page, no build step, no trackers, and nothing loaded from other sites.

- `index.html`: the page. `style.css` is its styling and `page.js` starts the 3D diagram.
- `.htaccess`: the start page and the security headers. Its Content-Security-Policy blocks inline scripts, inline styles and anything from another site, so keep new code and styling in files.
- `hero.js`: the "pick a backup" game at the top. The made-up example is the `WIRES` block.
- `outage.js`: the August 12 outage as 1,000 squares, each 0.1% of staked SOL.
- `fonts/archivo.woff2`: our own copy of Archivo (OFL, see `fonts/archivo-LICENSE.txt`). `.htaccess` needs `font-src 'self'` for it.
- `how.js`: the 3D "How it works" diagram. Plain JavaScript; the example it shows is a block of data at the top.
- `vendor/three.min.js`: our own copy of [three.js](https://threejs.org) 0.186.1 (MIT, see `vendor/three-LICENSE.txt`), cut down to the parts `how.js` uses.
- `how-it-works.svg`: the still version. The page shows it when a visitor prefers reduced motion or has no JavaScript or WebGL, and the main README uses it too.
- `sitemap.xml`: the list of pages for search engines. Update `lastmod` when the page's content changes, and add a `<url>` block for each new page.
- `robots.txt`: lets every crawler in and points to the sitemap.
- `og.png`: 1280x640 social preview image, used for Open Graph/Twitter cards and as the GitHub social preview.

## Preview it

Run `python3 -m http.server` in this folder and open http://localhost:8000. Opening the file directly shows the still picture, because browsers block script modules on `file://`.

## Rebuild three.js

If `how.js` starts using another part of three.js, rebuild the vendor file. `entry.js` is one line, `export { ...every THREE name how.js uses } from "three"`:

```bash
npm install three@0.186.1 esbuild
npx esbuild entry.js --bundle --minify --format=esm --legal-comments=inline --outfile=vendor/three.min.js
```
