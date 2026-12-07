#!/usr/bin/env python3
# Copyright 2026 Peter Seddon
# SPDX-License-Identifier: Apache-2.0
"""Test the server snippets in real containers.

Usage: python3 tests/servers/run.py [nginx] [nginx-minimal] [apache] [apache-minimal] [apache-htaccess] [caddy]

Needs Docker. Each target starts the official image with the kit's snippet and
an example docroot, then checks every response the notice and the check
directory must produce. IIS cannot run here; see docs/site-owner-guide.md.
"""
import http.client
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import time

KIT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / "python/src"))
from security_testing_notice.sfv import Token, parse_item  # noqa: E402

SNIP = KIT / "snippets"
WORDING = (SNIP / "notice/notice.txt").read_text().strip()
PATH = "/.well-known/security-testing/"
# Fixed test values (22+ base64url characters). Never use fixed values for a
# real check; testers generate fresh random ones.
CODE = "kitTestCode_0123456789abcdef"
PROOF = "kitTestProof-ZYXWVUTSRQponmlk"
CODE_TXT = "kitTestExtCode_0123456789ab"   # published only as CODE_TXT.txt
UNKNOWN = "kitUnknownCode_9876543210zyx"
NEW = "kitWriteProbe_AAAAAAAAAAAAAAAA"

IMAGES = {"nginx": "nginx:1.27-alpine", "nginx-minimal": "nginx:1.27-alpine",
          "apache": "httpd:2.4-alpine", "apache-minimal": "httpd:2.4-alpine",
          "apache-htaccess": "httpd:2.4-alpine", "caddy": "caddy:2-alpine"}


def docroot(tmp):
    root = tmp / "html"
    (root / ".well-known/security-testing").mkdir(parents=True)
    head = (SNIP / "html/head-comment.html").read_text()
    body = (SNIP / "html/body-first-line.html").read_text()
    (root / "index.html").write_text(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n" + head +
        "<meta charset=\"utf-8\">\n<title>Example</title>\n"
        "<script src=\"/app.js\"></script>\n</head>\n<body>\n" + body +
        "<h1>Example site</h1>\n</body>\n</html>\n")
    shutil.copy(SNIP / "html/404.html", root / "404.html")
    shutil.copy(SNIP / "text/robots.txt", root / "robots.txt")
    (root / "app.js").write_text((SNIP / "text/script-comment.js").read_text()
                                 + "console.log('example');\n")
    (root / ".well-known/security.txt").write_text(
        "Contact: mailto:security@example.com\n"
        "Expires: 2027-11-28T00:00:00Z\n" +
        (SNIP / "text/security.txt").read_text())
    (root / ".well-known/security-testing" / CODE).write_text(PROOF + "\n")
    (root / ".well-known/security-testing" / (CODE_TXT + ".txt")).write_text(PROOF + "\n")
    return root


def insert_before_last_brace(conf, extra):
    i = conf.rstrip().rfind("}")
    return conf[:i] + extra + conf[i:]


def setup_nginx(tmp, root, snippet="security-testing.conf"):
    site = (SNIP / "servers/nginx/example-site.conf").read_text()
    site = insert_before_last_brace(site, (
        "    # kit test routes\n"
        "    location = /__kit_test/403 { return 403; }\n"
        "    location = /__kit_test/500 { return 500; }\n"))
    (tmp / "site.conf").write_text(site)
    return ["-v", f"{root}:/usr/share/nginx/html:ro",
            "-v", f"{SNIP/'servers/nginx'/snippet}:/etc/nginx/snippets/security-testing.conf:ro",
            "-v", f"{tmp/'site.conf'}:/etc/nginx/conf.d/default.conf:ro"]


def base_httpd_conf(image):
    return subprocess.run(["docker", "run", "--rm", image, "cat",
                           "/usr/local/apache2/conf/httpd.conf"],
                          check=True, capture_output=True, text=True).stdout


def enable_modules(conf, *mods):
    for m in mods:
        conf = conf.replace(f"#LoadModule {m}_module", f"LoadModule {m}_module")
    return conf


def setup_apache(tmp, root, snippet_name="security-testing.conf"):
    conf = enable_modules(base_httpd_conf(IMAGES["apache"]), "headers", "alias")
    snippet = (SNIP / "servers/apache" / snippet_name).read_text().replace(
        "/var/www/html", "/usr/local/apache2/htdocs")
    (tmp / "security-testing.conf").write_text(snippet)
    conf += ("\nInclude conf/security-testing.conf\n"
             "ErrorDocument 404 /404.html\n"
             "# kit test routes\n"
             "Redirect 403 /__kit_test/403\n"
             "Redirect 500 /__kit_test/500\n")
    (tmp / "httpd.conf").write_text(conf)
    return ["-v", f"{root}:/usr/local/apache2/htdocs:ro",
            "-v", f"{tmp/'httpd.conf'}:/usr/local/apache2/conf/httpd.conf:ro",
            "-v", f"{tmp/'security-testing.conf'}:/usr/local/apache2/conf/security-testing.conf:ro"]


def setup_apache_htaccess(tmp, root):
    conf = enable_modules(base_httpd_conf(IMAGES["apache"]), "headers", "alias")
    # Allow .htaccess in the document root, as a shared host would.
    marker = '<Directory "/usr/local/apache2/htdocs">'
    i = conf.index(marker)
    j = conf.index("AllowOverride None", i)
    conf = conf[:j] + "AllowOverride All" + conf[j + len("AllowOverride None"):]
    conf += "\nErrorDocument 404 /404.html\n"
    (tmp / "httpd.conf").write_text(conf)
    # Test routes live in .htaccess here: a server-level Redirect would answer
    # before .htaccess is read, which is a known gap of the .htaccess form.
    (root / ".htaccess").write_text(
        (SNIP / "servers/apache/htaccess-root").read_text() +
        "\n# kit test route\nRedirect 500 /__kit_test/500\n")
    (root / "__kit_test/403").mkdir(parents=True)
    (root / "__kit_test/403/.htaccess").write_text("Require all denied\n")
    shutil.copy(SNIP / "servers/apache/htaccess-check-dir",
                root / ".well-known/security-testing/.htaccess")
    return ["-v", f"{root}:/usr/local/apache2/htdocs:ro",
            "-v", f"{tmp/'httpd.conf'}:/usr/local/apache2/conf/httpd.conf:ro"]


def setup_caddy(tmp, root):
    cf = (SNIP / "servers/caddy/Caddyfile.example").read_text()
    # A named host would make Caddy fetch a certificate; test on plain :80.
    cf = cf.replace("example.com {", ":80 {")
    cf = insert_before_last_brace(cf, (
        "\t# kit test routes\n"
        "\terror /__kit_test/403 403\n"
        "\terror /__kit_test/500 500\n"))
    (tmp / "Caddyfile").write_text(cf)
    return ["-v", f"{root}:/srv:ro",
            "-v", f"{tmp/'Caddyfile'}:/etc/caddy/Caddyfile:ro",
            "-v", f"{SNIP/'servers/caddy/security-testing.caddy'}:/etc/caddy/security-testing.caddy:ro"]


SETUP = {"nginx": setup_nginx,
         "nginx-minimal": lambda t, r: setup_nginx(t, r, "security-testing-minimal.conf"),
         "apache": setup_apache,
         "apache-minimal": lambda t, r: setup_apache(t, r, "security-testing-minimal.conf"),
         "apache-htaccess": setup_apache_htaccess, "caddy": setup_caddy}


class Client:
    def __init__(self, port):
        self.port = port

    def req(self, method, path, body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = {"Host": "example.com", "Cache-Control": "no-cache"}
        h.update(headers or {})
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r, data


def header_ok(r):
    """The notice header is present once and parses to the exact value."""
    vals = r.msg.get_all("Security-Testing") or []
    if len(vals) != 1:
        return False, f"{len(vals)} Security-Testing field lines"
    try:
        item, params = parse_item(vals[0])
    except ValueError as e:
        return False, f"unparseable: {e}"
    if not (isinstance(item, Token) and item == "not-authorized"):
        return False, f"value {item!r}"
    if params.get("check") != PATH or isinstance(params.get("check"), Token):
        return False, f"check={params.get('check')!r}"
    return True, ""


def body_first_line(html):
    i = html.find("<body>")
    if i < 0:
        return ""
    rest = html[i + len("<body>"):].lstrip("\r\n")
    return rest.split("\n", 1)[0]


def run_checks(cl):
    rows = []

    def row(name, ok, detail=""):
        rows.append((name, bool(ok), detail))

    def status_and_header(name, method, path, want_status, body=None):
        r, data = cl.req(method, path, body=body)
        hok, why = header_ok(r)
        st_ok = r.status in want_status if isinstance(want_status, (set, tuple)) else r.status == want_status
        row(name, st_ok and hok, f"status {r.status}" + (f"; {why}" if why else ""))
        return r, data

    r, data = status_and_header("GET / -> 200 with header", "GET", "/", 200)
    html = data.decode()
    row("home page: first line after <body> is the notice comment",
        body_first_line(html) == f"<!-- {WORDING} -->")
    head = html[html.find("<head>"):html.find("</head>")]
    row("home page: head comment comes before any script",
        0 <= head.find(PATH) < (head.find("<script") if "<script" in head else 10**9))
    status_and_header("HEAD / -> 200 with header", "HEAD", "/", 200)
    r, data = status_and_header("GET missing page -> 404 with header", "GET", "/no-such-page", 404)
    row("404 page: first line after <body> is visible notice text",
        body_first_line(data.decode(errors="replace")) == f"<p>{WORDING}</p>")
    status_and_header("403 response carries header", "GET", "/__kit_test/403", 403)
    status_and_header("500 response carries header", "GET", "/__kit_test/500", 500)
    r, data = status_and_header("robots.txt -> 200 with header", "GET", "/robots.txt", 200)
    txt = data.decode()
    row("robots.txt: notice comment present, no Allow/Disallow added",
        f"# {WORDING}" in txt and "allow:" not in txt.lower())
    r, data = status_and_header("security.txt -> 200 with header", "GET", "/.well-known/security.txt", 200)
    row("security.txt: Security-Testing field present once",
        data.decode().count("\nSecurity-Testing: not-authorized; check=https://example.com" + PATH) == 1)

    # The check directory.
    status_and_header("check directory with slash -> 404 (no listing)", "GET", PATH, 404)
    status_and_header("check directory without slash -> 404 (no redirect)", "GET", PATH.rstrip("/"), 404)
    status_and_header("unknown code -> 404", "GET", PATH + UNKNOWN, 404)
    r, data = status_and_header("published check -> 200 with header", "GET", PATH + CODE, 200)
    row("published check: body is proof + LF", data == (PROOF + "\n").encode(), repr(data[:60]))
    ct = (r.getheader("Content-Type") or "").replace(" ", "").lower()
    row("published check: Content-Type text/plain; charset=utf-8",
        ct == "text/plain;charset=utf-8", r.getheader("Content-Type"))
    row("published check: Cache-Control no-store",
        "no-store" in (r.getheader("Cache-Control") or "").lower(), r.getheader("Cache-Control"))
    row("published check: no notice text in body", WORDING.encode() not in data and PATH.encode() not in data)
    status_and_header("HEAD published check -> 200", "HEAD", PATH + CODE, 200)
    r, _ = cl.req("GET", PATH + CODE + "/")
    row("check with trailing slash -> 404 (not 200, not a redirect)", r.status == 404, f"status {r.status}")
    r, _ = cl.req("GET", PATH + CODE_TXT)
    row("code.txt is not served for code (no extension mapping)", r.status == 404, f"status {r.status}")
    for extra in (CODE + ".txt", CODE + "/x", "sub/dir/" + CODE):
        r, _ = cl.req("GET", PATH + extra)
        row(f"other path under the directory -> 404 ({extra.replace(CODE, '<code>')})", r.status == 404,
            f"status {r.status}")

    # Writes must be refused and must not create anything.
    for method in ("PUT", "POST", "DELETE", "PATCH"):
        target = PATH + (CODE if method == "DELETE" else NEW)
        r, _ = cl.req(method, target, body=b"probe\n" if method != "DELETE" else None,
                      headers={"Content-Type": "text/plain"})
        row(f"{method} to check directory refused (4xx)", 400 <= r.status < 500, f"status {r.status}")
    r, _ = cl.req("GET", PATH + NEW)
    row("write probe created nothing", r.status == 404, f"status {r.status}")
    r, data = cl.req("GET", PATH + CODE)
    row("published check unchanged after writes", r.status == 200 and data == (PROOF + "\n").encode())

    # Informational: a malformed request. Some servers answer these before
    # reading any configuration, so the header can be absent; not a failure.
    try:
        s = socket.create_connection(("127.0.0.1", cl.port), timeout=5)
        s.sendall(b"GET / HTTP/1.1\r\nHost: a b\r\n\r\n")
        raw = s.recv(4096).decode(errors="replace")
        s.close()
        first = raw.split("\r\n", 1)[0]
        has = "security-testing:" in raw.lower()
        rows.append((f"(info) malformed request: {first}; header {'present' if has else 'absent'}", None, ""))
    except OSError as e:
        rows.append((f"(info) malformed request: {e}", None, ""))
    return rows


def site_mode_rows(port):
    """Run the kit's site-mode conformance checker against the container."""
    from security_testing_notice import HttpTransport
    from security_testing_notice.conformance.site import check_site
    res = lambda h, p: "127.0.0.1"  # noqa: E731
    rep = check_site(f"http://example.com:{port}", code=CODE, proof=PROOF,
                     transport=HttpTransport(resolve=res), check_options={"resolve": res})
    rows = [(f"site mode: {r.text}", r.ok if r.level != "INFO" else None, r.detail) for r in rep.rows]
    rows.append((f"site mode: {len(rep.failures)} MUST failures, {len(rep.warnings)} SHOULD warnings",
                 not rep.failures and not rep.warnings, ""))
    return rows


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def run_target(name):
    tmp = pathlib.Path(tempfile.mkdtemp(prefix=f"stkit-{name}-"))
    os.chmod(tmp, 0o755)
    root = docroot(tmp)
    args = SETUP[name](tmp, root)
    for p in tmp.rglob("*"):
        os.chmod(p, 0o755 if p.is_dir() else 0o644)
    port = free_port()
    cname = f"stkit-{name}-{port}"
    subprocess.run(["docker", "run", "-d", "--name", cname, "-p", f"127.0.0.1:{port}:80",
                    *args, IMAGES[name]], check=True, capture_output=True)
    try:
        cl = Client(port)
        for _ in range(50):
            try:
                cl.req("GET", "/robots.txt")
                break
            except OSError:
                time.sleep(0.2)
        else:
            logs = subprocess.run(["docker", "logs", cname], capture_output=True, text=True)
            raise RuntimeError(f"{name} did not start:\n{logs.stdout}{logs.stderr}")
        rows = run_checks(cl)
        rows += site_mode_rows(port)
        version = subprocess.run(["docker", "image", "inspect", "-f", "{{.RepoDigests}}", IMAGES[name]],
                                 capture_output=True, text=True).stdout.strip()
        return rows, version
    finally:
        subprocess.run(["docker", "rm", "-f", cname], capture_output=True)
        shutil.rmtree(tmp, ignore_errors=True)


def main(argv):
    targets = argv or list(SETUP)
    failed = 0
    for t in targets:
        rows, version = run_target(t)
        print(f"\n== {t} ({IMAGES[t]}) {version}")
        for name, ok, detail in rows:
            mark = "info" if ok is None else ("PASS" if ok else "FAIL")
            print(f"  {mark:4}  {name}" + (f"  [{detail}]" if detail and ok is False else ""))
            failed += ok is False
    print(f"\n{failed} failure(s)")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
