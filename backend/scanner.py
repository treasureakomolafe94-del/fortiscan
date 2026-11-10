"""FortiScan - non-intrusive scan engine.
Checks: HTTPS/TLS, security headers, CORS, cookies, info leaks, exposed files.
Only plain GET requests, no exploitation, no redirects followed, low concurrency.
"""
import asyncio
import ipaddress
import re
import socket
import ssl
import time

import httpx

UA = "FortiScan/0.1 (owner-verified security scan)"
TIMEOUT = 8.0
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
PENALTY = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}

# id: (severity, title, plain-language explanation, fix)
# This text is also the fallback shown when the AI is unavailable.
CATALOG = {
    "no-https": ("high", "Site is served over plain HTTP",
        "Anything your visitors type, including passwords, travels unprotected. Anyone on the same network can read or change it.",
        "Turn on HTTPS (most hosts give a free certificate through Let's Encrypt) and redirect all HTTP traffic to HTTPS."),
    "bad-cert": ("high", "HTTPS certificate is invalid or untrusted",
        "Browsers will warn visitors that your site is not safe, and the connection cannot be trusted.",
        "Replace the certificate with a valid one from a trusted authority such as Let's Encrypt, and make sure it covers your domain name."),
    "cert-expiring": ("medium", "HTTPS certificate expires very soon",
        "When the certificate expires, browsers will block your site with a scary warning.",
        "Renew the certificate now and turn on automatic renewal."),
    "no-hsts": ("medium", "HSTS header is missing",
        "Browsers are not told to always use the secure version of your site, so attackers can try to downgrade visitors to HTTP.",
        "Add the header: Strict-Transport-Security: max-age=31536000; includeSubDomains"),
    "missing-csp": ("medium", "Content-Security-Policy header is missing",
        "Nothing limits which scripts can run on your pages, which makes injected malicious scripts (XSS) much easier to pull off.",
        "Add a Content-Security-Policy header. Start with: default-src 'self' and loosen it only where your app needs it."),
    "missing-xfo": ("low", "Page can be embedded in other sites (clickjacking)",
        "Another website can load your page invisibly inside theirs and trick visitors into clicking things.",
        "Add the header: X-Frame-Options: DENY (or use CSP frame-ancestors 'self')."),
    "missing-xcto": ("low", "X-Content-Type-Options header is missing",
        "Browsers may guess file types and run files in ways you did not intend.",
        "Add the header: X-Content-Type-Options: nosniff"),
    "missing-referrer": ("low", "Referrer-Policy header is missing",
        "Full page addresses, which can contain private details, may be sent to other sites your visitors click through to.",
        "Add the header: Referrer-Policy: strict-origin-when-cross-origin"),
    "server-leak": ("low", "Server reveals its software and version",
        "Attackers' bots look for exact software versions to match against lists of known flaws.",
        "Remove or hide the Server and X-Powered-By headers in your server or framework settings."),
    "cors-wildcard": ("medium", "Any website can read your responses (CORS wildcard)",
        "Access-Control-Allow-Origin is set to * so any other website can request data from your app from a visitor's browser.",
        "Allow only your own domains, for example: Access-Control-Allow-Origin: https://yourapp.com"),
    "insecure-cookie": ("medium", "Cookies are missing protection flags",
        "Cookies without these flags can be stolen by scripts or sent over insecure connections, which can lead to account takeover.",
        "Set HttpOnly, Secure and SameSite=Lax (or Strict) on every cookie."),
    "exposed-env": ("critical", "Secret configuration file (.env) is public",
        "Anyone can download your passwords and API keys by visiting one web address. This is the easiest way for a bot to take over a startup.",
        "Remove the file from your public folder now, then change every password and key that was inside it."),
    "exposed-git": ("high", "Source code repository (.git) is public",
        "Attackers can download your entire source code and history, including any secrets that were ever committed.",
        "Block access to the .git folder on your server, deploy only built files, and rotate any secrets that were in the code."),
    "exposed-backup": ("high", "Backup file is publicly downloadable",
        "Backups often hold your whole database, including customer data.",
        "Delete the backup from the public folder and store backups somewhere private."),
    "exposed-phpinfo": ("medium", "PHP configuration page is public",
        "It shows detailed information about your server that helps attackers plan an attack.",
        "Delete phpinfo.php from the live site."),
    "exposed-listing": ("medium", "A folder's file list is public",
        "Anyone can browse and download files in that folder, including ones you never meant to share.",
        "Turn off directory listing on your server and remove files that should not be public."),
    "exposed-metrics": ("medium", "Internal metrics page is public",
        "It reveals how your system works inside, which helps attackers find weak spots.",
        "Restrict the /metrics page to your own network or require a login."),
    "exposed-actuator": ("high", "Framework management endpoint is public",
        "Management pages like this can expose settings, secrets and internals.",
        "Disable the endpoint or protect it behind authentication."),
    "exposed-status": ("medium", "Server status page is public",
        "It shows live server details and visitor activity.",
        "Restrict /server-status to localhost or trusted IPs."),
}


def make(fid, evidence=""):
    sev, title, plain, fix = CATALOG[fid]
    return {"id": fid, "severity": sev, "title": title,
            "evidence": evidence[:300], "plain": plain, "fix": fix}


def title_of(fid):
    return CATALOG[fid][1] if fid in CATALOG else fid


def score(findings):
    return max(0, 100 - sum(PENALTY[f["severity"]] for f in findings))


def grade(s):
    return "A" if s >= 90 else "B" if s >= 80 else "C" if s >= 65 else "D" if s >= 50 else "F"


def guard_ip(host):
    """Refuse to scan private/internal addresses (SSRF protection)."""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        raise ValueError("That domain does not resolve. Check the spelling.")
    for info in infos:
        if not ipaddress.ip_address(info[4][0]).is_global:
            raise ValueError("Scanning private or internal addresses is not allowed.")


def _cert_days(host, port):
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=6) as s:
        with ctx.wrap_socket(s, server_hostname=host) as t:
            exp = ssl.cert_time_to_seconds(t.getpeercert()["notAfter"])
    return int((exp - time.time()) // 86400)


def _not_html(r):
    return "text/html" not in r.headers.get("content-type", "")


PROBES = [
    ("/.env", "exposed-env", lambda r: _not_html(r) and re.search(r"^[A-Z][A-Z0-9_]{2,}=.+", r.text, re.M)),
    ("/.git/HEAD", "exposed-git", lambda r: r.text.strip().startswith("ref:")),
    ("/backup.sql", "exposed-backup", lambda r: _not_html(r) and re.search(r"CREATE TABLE|INSERT INTO", r.text)),
    ("/backup.zip", "exposed-backup", lambda r: r.content[:2] == b"PK"),
    ("/phpinfo.php", "exposed-phpinfo", lambda r: "phpinfo()" in r.text or "PHP Version" in r.text),
    ("/ftp", "exposed-listing", lambda r: re.search(r"listing directory|index of /", r.text, re.I)),
    ("/metrics", "exposed-metrics", lambda r: "# HELP" in r.text),
    ("/actuator/env", "exposed-actuator", lambda r: "propertySources" in r.text),
    ("/server-status", "exposed-status", lambda r: "Apache Server Status" in r.text),
]


async def scan(domain, base=None):
    """Return a list of findings for an owner-verified domain."""
    host, _, port = domain.partition(":")
    candidates = [base] if base else [f"https://{domain}", f"http://{domain}"]
    hdr = {"User-Agent": UA}
    findings, verify, resp, origin = [], True, None, None

    for url in candidates:
        try:
            async with httpx.AsyncClient(timeout=TIMEOUT, headers=hdr, verify=verify) as c:
                resp = await c.get(url)
            origin = url
            break
        except httpx.HTTPError as e:
            if url.startswith("https") and "CERTIFICATE" in repr(e).upper():
                findings.append(make("bad-cert", str(e)))
                verify = False
                try:
                    async with httpx.AsyncClient(timeout=TIMEOUT, headers=hdr, verify=False) as c:
                        resp = await c.get(url)
                    origin = url
                    break
                except httpx.HTTPError:
                    pass
    if resp is None:
        raise RuntimeError("Could not reach the site. Check the address and that it is online.")

    https = origin.startswith("https")
    h = resp.headers
    if not https:
        findings.append(make("no-https", f"Reached the site at {origin}"))
    else:
        if "strict-transport-security" not in h:
            findings.append(make("no-hsts"))
        if verify:
            try:
                days = await asyncio.to_thread(_cert_days, host, int(port or 443))
                if days <= 14:
                    findings.append(make("cert-expiring", f"Certificate expires in {days} days"))
            except Exception:
                pass

    csp = h.get("content-security-policy", "")
    if not csp:
        findings.append(make("missing-csp"))
    if "x-frame-options" not in h and "frame-ancestors" not in csp:
        findings.append(make("missing-xfo"))
    if "x-content-type-options" not in h:
        findings.append(make("missing-xcto"))
    if "referrer-policy" not in h:
        findings.append(make("missing-referrer"))

    leak = [f"{k}: {h[k]}" for k in ("server", "x-powered-by") if re.search(r"\d", h.get(k, ""))]
    if leak:
        findings.append(make("server-leak", "; ".join(leak)))
    if h.get("access-control-allow-origin") == "*":
        findings.append(make("cors-wildcard", "Access-Control-Allow-Origin: *"))

    needed = [("HttpOnly", "httponly"), ("SameSite", "samesite")] + ([("Secure", "secure")] if https else [])
    bad = []
    for ck in h.get_list("set-cookie"):
        missing = [label for label, key in needed if key not in ck.lower()]
        if missing:
            bad.append(f"{ck.split('=')[0]} missing {', '.join(missing)}")
    if bad:
        findings.append(make("insecure-cookie", "; ".join(bad)))

    sem = asyncio.Semaphore(4)
    async with httpx.AsyncClient(timeout=TIMEOUT, headers=hdr, verify=verify) as c:
        async def probe(path, fid, ok):
            async with sem:
                try:
                    r = await c.get(origin + path)
                except httpx.HTTPError:
                    return None
            if r.status_code == 200 and bool(ok(r)):
                return make(fid, f"GET {path} returned HTTP 200 with sensitive-looking content")
            return None
        results = await asyncio.gather(*(probe(*p) for p in PROBES))
    findings += [r for r in results if r]

    seen = {}
    for f in findings:
        seen.setdefault(f["id"], f)
    return sorted(seen.values(), key=lambda f: SEV_ORDER[f["severity"]])
