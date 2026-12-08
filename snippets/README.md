# Snippets

<!-- Copyright 2026 Peter Seddon. Licensed under CC BY 4.0. -->

Paste-ready text for every channel of the Security-Testing notice, and server
configs for the header and the check directory. See
[docs/site-owner-guide.md](../docs/site-owner-guide.md) for where each one goes.

Everything here is public domain (CC0 1.0, see `LICENSES/CC0-1.0.txt`):
paste it into your site and servers as it is, with no credit or notice. The
files in `notice/`, `html/` and `text/` carry no header so they can be pasted
verbatim; files in `servers/` say CC0 at the top.

| File | Channel |
|---|---|
| `notice/notice.txt` | The recommended wording, alone |
| `notice/header-field.txt` | The header field |
| `notice/header-field-transition.txt` | Optional `X-Security-Testing` alias |
| `html/head-comment.html` | HTML comment in `<head>`, before any script |
| `html/body-first-line.html` | First line after `<body>` on normal pages (comment, not visible) |
| `html/error-first-line.html` | First line after `<body>` on the 404 and failed sign-in (401) pages (visible) |
| `html/404.html` | A complete 404 page with both |
| `text/404.txt` | A plain-text 404 body |
| `text/robots.txt` | Comment line for `/robots.txt` |
| `text/security.txt` | The notice as a comment, and the field, for `/.well-known/security.txt` (replace `example.com`) |
| `text/script-comment.js` | Comment for the top of a script |
| `text/style-comment.css` | Comment for the top of a stylesheet |
| `text/text-first-line.txt` | First line of a plain-text resource |
| `servers/nginx/` | nginx include, the project site's minimal form, and an example server block |
| `servers/apache/` | Apache 2.4 config, the project site's minimal form, and `.htaccess` forms |
| `servers/caddy/` | Caddy snippet + example Caddyfile |
| `servers/cloudflare-pages/` | `_headers` for Cloudflare Pages, as used on the project site (tested on Pages) |
| `servers/iis/` | IIS `web.config` (not yet tested on IIS) |
