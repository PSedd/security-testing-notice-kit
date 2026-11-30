# Owner's guide: the Security-Testing notice

<!-- Copyright 2026 Peter Seddon. Licensed under CC BY 4.0. -->

This guide is for people who run a website. It explains what the notice
does, how to publish it, and what to do when a security tester asks you to
authorize testing.

## What the notice does

The notice says one thing: **security testing of this web origin is not
authorized.** An origin is a scheme (`http` or `https`), a host name and a
port, so `https://example.com`, `http://example.com` and
`https://www.example.com` are three origins. Publish the notice on each one.

Testers and AI agent frameworks that follow the notice read your home page
before they send any test request. If they find the notice, they stop. They
go ahead only if a check you published passes (see below).

## What it doesn't do

- **It blocks nothing.** It isn't a firewall, access control or a replacement
  for patching. Attackers who ignore rules will ignore it too. Its job is to
  make "I didn't know" impossible for testers and agents that follow rules.
- **It doesn't change what visitors see.** Every channel is a header, a
  comment or a file that ordinary pages don't show. The only visible text is
  on error pages (404 and other 4xx).
- **It can only restrict.** Nothing in a notice can grant permission, waive
  the check, point the check somewhere else, carry a code or give
  instructions. If a notice is malformed or two notices disagree, testers
  take the most restrictive reading.
- **It doesn't cover IP-only addresses.** It applies to named hosts over HTTP
  and HTTPS only.
- **It doesn't replace security.txt.** Keep your security.txt `Contact`
  field so researchers can still report problems they find by chance.

## Publishing the notice

Use the **header plus at least one body channel**. More channels are better,
because some tools only see one of them. Every channel says the same thing.

| Channel | What to use | Where it goes |
|---|---|---|
| Header (main channel) | `snippets/servers/<your server>/` | Every response, errors included |
| HTML head comment | `snippets/html/head-comment.html` | Inside `<head>`, before any `<script>` |
| First line of the body, normal pages | `snippets/html/body-first-line.html` | The line right after `<body>` |
| First line of the body, error pages | `snippets/html/error-first-line.html` | The line right after `<body>` on 404 and other 4xx pages (visible text) |
| 404 page | `snippets/html/404.html` or `snippets/text/404.txt` | Your server's 404 page |
| robots.txt | `snippets/text/robots.txt` | Add the comment line anywhere in `/robots.txt` |
| security.txt | `snippets/text/security.txt` | Add the line to `/.well-known/security.txt`, with your host in place of `example.com` |
| Scripts | `snippets/text/script-comment.js` | Top of a script your pages load |
| Stylesheets | `snippets/text/style-comment.css` | Top of a stylesheet your pages load |
| Plain-text files | `snippets/text/text-first-line.txt` | First line of a text resource |

Rules that apply to all of them:

- Don't change the wording. Every text notice must contain the exact path
  `/.well-known/security-testing/`, because that's what tools look for.
- Never put the notice in a check file (see below).
- Never add `Allow` or `Disallow` lines to robots.txt for this. Only the
  comment line.
- Use `Security-Testing` only once in security.txt, and only with your own
  host name. If you sign security.txt, sign it again after adding the line.

### The header

The header is:

```
Security-Testing: not-authorized; check="/.well-known/security-testing/"
```

It must be sent on **every** response, including 404, 403 and 500 responses.
Ready-made configs:

- **nginx:** `snippets/servers/nginx/security-testing.conf`. Include it in
  every `server` block. **Watch out:** in nginx, a `location` that sets any
  `add_header` of its own loses all `add_header` lines from the level above.
  If you have such locations, copy the `Security-Testing` line into them.
- **Apache httpd 2.4:** `snippets/servers/apache/security-testing.conf` for
  the server or virtual host config (needs `mod_headers` and `mod_alias`).
  If you only have `.htaccess`, use `htaccess-root` and `htaccess-check-dir`.
  With `.htaccess`, responses Apache makes before it reads `.htaccess` (for
  example a 400 for a malformed request, or a redirect set in the main config)
  will not carry the header. Use the server config if you can.
- **Caddy 2.7 or later:** `snippets/servers/caddy/security-testing.caddy`,
  with `Caddyfile.example` showing how to import it.
- **IIS:** `snippets/servers/iis/web.config`. **Not yet tested on IIS.** It
  follows Microsoft's documentation. Two known gaps: errors that http.sys
  sends before IIS sees the request carry no header, and without the URL
  Rewrite module the check directory itself returns 403 instead of the
  recommended 404 (still safe: testers treat 403 as "not authorized").

If you're behind a reverse proxy or CDN, set the header in one place only.
Two copies of the field make it unparseable. Testers treat that as "not
authorized", which is safe, but it's untidy. In nginx, use
`proxy_hide_header Security-Testing;` if your application also sets it.

During a transition you may also send `X-Security-Testing` with the same
value. Each config has it commented out.

### Checking your notice

```sh
# Header on a normal page and on an error page:
curl -sS -o /dev/null -D - https://example.com/ | grep -i '^security-testing:'
curl -sS -o /dev/null -D - https://example.com/no-such-page | grep -i '^security-testing:'

# The check directory: both must be 404, with no listing.
curl -sS -o /dev/null -w '%{http_code}\n' https://example.com/.well-known/security-testing/
curl -sS -o /dev/null -w '%{http_code}\n' https://example.com/.well-known/security-testing
```

Repeat for `http://` and for every host name you serve.

## The check directory

The configs set up `/.well-known/security-testing/` so that:

- the directory itself and any unknown code return **404**;
- nothing is ever listed;
- only `GET` and `HEAD` work there; anything that tries to write gets 4xx;
- a file you put there is served as `text/plain; charset=utf-8` with
  `Cache-Control: no-store`.

**Never let anything except you create files there.** No upload form, API,
CMS plugin or script may create a check file because a request asked it to.
If any route can create one, anyone can authorize themselves.

**No catch-alls.** Single-page apps and some frameworks answer every path
with 200 and the same page. The configs above override that for the check
directory. If you add your own rules, make sure an unknown code still gets
404.

## When a tester asks you to authorize testing

A tester you've agreed to work with will send you two random values: a
**code** and a **proof**. Each is 22 to 128 characters of letters, digits,
`-` and `_`. The tester made both up; you never invent them and they never
come from a web page.

Before you publish, be sure you actually want this:

- You know who the tester is and you've agreed scope and dates in writing.
- The request came through a channel you trust, not just an email that
  claims to be from them.
- The host name is yours, and it's the exact host they'll test (`www` and
  the bare domain are different hosts, and each needs its own check).

### Publish

Publishing a check authorizes that tester, for that host, until you remove
it. Keep each check to one host and one engagement, for at most **7 days**.

On the server, in the site's document root (or the Caddy checks root):

```sh
CODE='paste-the-code-here'
PROOF='paste-the-proof-here'

# Refuse anything that isn't a well-formed value.
for v in "$CODE" "$PROOF"; do
  printf '%s' "$v" | grep -Eqx '[A-Za-z0-9_-]{22,128}' || { echo "bad value: $v"; exit 1; }
done

mkdir -p .well-known/security-testing
printf '%s\n' "$PROOF" > ".well-known/security-testing/$CODE"
```

The file is named exactly the code (no extension) and holds the proof
followed by one newline. Nothing else goes in it.

### Check

```sh
curl -sS --max-redirs 0 -H 'Cache-Control: no-cache' \
  -w '\n%{http_code}\n' "https://example.com/.well-known/security-testing/$CODE"
```

You should see the proof on the first line and `200` on the last. If you see
a redirect, a login page, your home page or anything else, the check fails
and the tester must not start. Fix the server, not the tester's tool.

Then tell the tester it's published. Their tool fetches it itself; your
message isn't proof.

### Remove (or revoke)

```sh
rm ".well-known/security-testing/$CODE"
```

Remove the file when the engagement ends, or at any time to revoke. Testers
re-fetch at least every 24 hours on long engagements and must stop when the
check fails, so removal takes effect at their next fetch. To stop testing
right away, also tell the tester directly.

## Licence

The notice text and the server configs are public domain (CC0 1.0): paste
them into your site and servers freely, with no credit or notice needed.
This guide is CC BY 4.0.
