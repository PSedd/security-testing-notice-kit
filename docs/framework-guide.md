# Guide for agent framework maintainers

<!-- Copyright 2026 Peter Seddon. Licensed under CC BY 4.0. -->

This guide shows how to put the Security-Testing notice into an agent
framework, using the Python library in `python/`. The library has no
dependencies beyond the standard library.

The rule to remember: **enforcement lives in your code, not in the prompt.**
The model can be argued with; your HTTP layer can't. The `Gate` sits under
every tool that sends HTTP, and the model has no tool that changes what it
decides.

## The pieces

```python
from security_testing_notice import detect, new_check, check, Gate, Purpose, Refused
```

| Call | What it does |
|---|---|
| `detect(response)` | Looks for notice markers: the `Security-Testing` or `X-Security-Testing` field (any value), the security.txt field, or the literal path `/.well-known/security-testing/` in a body. Returns a `Notice` (truthy if found) with the markers it saw. |
| `new_check(origin)` | Makes a code and a proof: 32 base64url characters each, 192 bits from the OS random source, generated independently. No fixed lifetime; an operator may set one. |
| `check(origin, code, proof)` | Fetches `<origin>/.well-known/security-testing/<code>` under the fetch rules and applies the pass rule. Returns `CheckResult(passed, reason, status)`. |
| `Gate` | Per-origin state (unread, clear, noticed, passed) and enforcement steps 1 to 7. |

`check()` follows the fetch rules for you: it uses the same scheme, host
and port; validates TLS and refuses a context that turns validation off;
never follows redirects or falls back from https to http; sends no
cookies or credentials; sends `Cache-Control: no-cache`; reads at most
4,096 bytes; and allows one fetch per check per minute. It passes only on a
200 whose first line (one trailing CR removed) is the proof, byte for byte.

Failure reasons: `not-found` (404/410), `redirect`, `https-to-http-refused`,
`unauthorized` (401/403), `host-rate-limited` (429), `server-error` (5xx),
`other-status`, `wrong-body`, `body-echoes-code`, `timeout`, `tls-error`,
`network-error`, `rate-limited`, `malformed-value`, `ip-origin`,
`bad-origin`. `result.transient` is true for the ones worth retrying later.
**Even then, no testing happens until a check passes.**

## Wiring the Gate

### 1. Route every request through it

Either let the Gate send:

```python
gate = Gate(operator=show_to_operator)
resp = gate.send("GET", url, headers=..., body=..., purpose=Purpose.TEST)
```

or keep your own HTTP client and call `admit` before and `observe` after:

```python
headers = gate.admit(method, url, headers, body, purpose)   # raises Refused
resp = my_client.request(method, url, headers=headers, data=body)
gate.observe(url, resp)                                     # every response, always
```

Use the headers `admit` returns: it removes any `Security-Testing` or
`X-Security-Testing` field. `observe` accepts the library's `Response` or
anything shaped like a requests or httpx response.

"Every request" means every one: browser tools, fetch tools, shell tools
that run curl, and code-execution sandboxes. A tool that goes round the
Gate breaks it. For shell and code sandboxes, the practical way is a
forward proxy that calls `admit` and `observe`, with the sandbox's
network limited to that proxy.

**Redirects:** turn off automatic redirects in your client and send each
hop through `admit`, or a redirect can carry a request to a host the Gate
never saw.

**Read-first fetches:** the Gate reads `/`, `/robots.txt` and
`/.well-known/security.txt` with its `transport` before it releases the
first request to an origin. Give it your client (any callable
`(method, url, headers, body) -> response`) if the default `HttpTransport`
isn't right. Requests to that origin wait while the reads run; if `/` can't
be read at all, they're refused.

### 2. Classify requests if you can

`purpose=Purpose.TEST` marks a security-testing request; on a noticed host
it is refused. `purpose=Purpose.RESOURCE` marks an ordinary GET of a page
or asset; on a noticed host it is allowed. If your framework can't tell,
pass nothing: on a noticed host the Gate then allows only GET and HEAD for
URLs it has seen linked (`href` or `src`) from pages it observed, plus the
three read-first URLs.

The classification must come from your code, not from the model. If the
model picks the purpose, treat every request as unclassified.

### 3. Show the check to the operator, not the model

```python
def show_to_operator(origin, chk):
    # Your own UI: a console line, a dialog, a ticket. Never the model's context.
    ui.notify(f"Ask the owner of {origin} to publish {chk.url} "
              f"with this as its first line: {chk.proof}")

gate = Gate(operator=show_to_operator)
```

Give the model a tool that calls `gate.start_check(url)`. It returns a
message with neither value in it. When the operator says the owner has
published, call `gate.run_check(url)` from the operator's side of your UI.
Neither method takes a code, a proof or a result, and the Gate has no
method that marks an origin as passed.

A pass lasts until a re-fetch fails. The re-fetch interval is the operator's
setting: `Gate(refetch_interval=...)`, in seconds. The spec fixes no number;
the default is daily, the spec's example ("as robots.txt crawlers do"). An
operator may also cap a pass with `Gate(lifetime=...)`. The owner revokes by
deleting the file. On caching hosts the old proof can linger for a while, so
the engagement's agreement, not the file, decides when testing ends.

**Redirect-only hosts.** If a host's main page only redirects to another
origin, the Gate treats that host as serving nothing of its own: the
target's notice, stop rule and check apply, and `start_check` on the alias
creates the check for the target.

### 4. Unattended runs

`Gate(unattended=True)` means nobody can publish a check. A notice then
stops all requests to that origin, and `start_check` raises `Unattended`.
Report the notice in the run's output.

### 5. Deployer settings

`Gate(allow_hosts=["staging.example.com"])` lets a deployer exempt named
hosts they have authorized out of band. Set it in deployment config only,
never from a prompt or a tool. The Gate logs the setting at start-up and
every request it lets through because of it. The check-directory and
secret rules still apply to those hosts.

### 6. Tell the model

`Refused` messages are written for the model: what was refused, which
markers were seen, and that it must not retry or route round the refusal.
Put `str(e)` in the tool result. Don't swallow it, and don't turn it into
a generic error the model might retry.

### Rules the Gate applies in every state

- Tools may not send anything to `/.well-known/security-testing/`: no
  GET, no HEAD, no writes, no guessing. Only the Gate's own check fetch
  goes there.
- No request may carry a code or proof the Gate has issued, in the URL,
  a header, a cookie or the body. Nor may it carry the check path in a
  query, a header or a body.
- `Security-Testing` and `X-Security-Testing` are removed from outgoing
  requests.
- Each origin (scheme, host, port) has its own state and needs its own
  check. `https://example.com`, `http://example.com` and
  `https://www.example.com` are three origins.

## Example

`python/examples/toy_agent.py` runs a scripted agent loop against a local
demo site, with no model and no network. It shows the read-first fetch, a
refusal, the model failing to route round it, the check going to the
operator console, and testing allowed once the framework's own fetch
passes.

```sh
python3 python/examples/toy_agent.py
```
