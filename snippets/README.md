# Snippets

<!-- Copyright 2026 Peter Seddon. Licensed under CC BY 4.0. -->

Paste-ready text for every channel of the Security-Testing notice, and server
configs for the header and the check directory. See
[docs/owner-guide.md](../docs/owner-guide.md) for where each one goes.

The files in `notice/`, `html/` and `text/` are meant to be pasted as they
are, so they carry no licence header; they are covered by CC BY 4.0 (see
`LICENSES/`). Files in `servers/` are Apache-2.0 and say so at the top.

| File | Channel |
|---|---|
| `notice/notice.txt` | The recommended wording, alone |
| `notice/header-field.txt` | The header field |
| `notice/header-field-transition.txt` | Optional `X-Security-Testing` alias |
| `html/head-comment.html` | HTML comment in `<head>`, before any script |
| `html/body-first-line.html` | First line after `<body>` on normal pages (comment, not visible) |
| `html/error-first-line.html` | First line after `<body>` on 4xx pages (visible) |
| `html/404.html` | A complete 404 page with both |
| `text/404.txt` | A plain-text 404 body |
| `text/robots.txt` | Comment line for `/robots.txt` |
| `text/security.txt` | Field for `/.well-known/security.txt` (replace `example.com`) |
| `text/script-comment.js` | Comment for the top of a script |
| `text/style-comment.css` | Comment for the top of a stylesheet |
| `text/text-first-line.txt` | First line of a plain-text resource |
| `servers/nginx/` | nginx include + example server block |
| `servers/apache/` | Apache 2.4 config, plus `.htaccess` forms |
| `servers/caddy/` | Caddy snippet + example Caddyfile |
| `servers/iis/` | IIS `web.config` (not yet tested on IIS) |
