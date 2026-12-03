"""FortiScan - prototype API.
Privacy by design: raw scan output is never written to disk. The database keeps only
accounts, verified domains, an audit log, and per-scan score + finding IDs (for history/diff).
"""
import asyncio
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import time
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

# Maximum password length accepted (prevents hash-DoS via pbkdf2 with huge inputs)
MAX_PASSWORD = 128

from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent.parent / ".env")

from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException  # noqa: E402
from fastapi.middleware.cors import CORSMiddleware  # noqa: E402
from fastapi.responses import FileResponse  # noqa: E402
from fastapi.staticfiles import StaticFiles  # noqa: E402
from pydantic import BaseModel  # noqa: E402

import ai  # noqa: E402
import scanner  # noqa: E402

DB = Path(__file__).with_name("app.db")
INDEX = Path(__file__).resolve().parent.parent / "frontend" / "index.html"
ASSETS = Path(__file__).resolve().parent.parent / "frontend" / "assets"
TARGET_SCORE = 80
# DEMO_MODE defaults to off — must be explicitly enabled for local development.
# Never leave this on in a deployed environment.
DEMO_MODE = os.getenv("DEMO_MODE", "0") == "1"
DEMO = {"localhost:3000": "http://127.0.0.1:3000"}  # intentionally vulnerable OWASP Juice Shop
RESULTS = {}  # scan_id -> status/report, memory only, pruned after 1 hour

app = FastAPI(title="FortiScan")
app.mount("/assets", StaticFiles(directory=ASSETS, check_dir=False), name="assets")

# Restrict cross-origin access to the app's own origin.
# In production replace the localhost origin with your real domain.
_ALLOWED_ORIGINS = os.getenv("ALLOWED_ORIGINS", "http://127.0.0.1:8000").split(",")
app.add_middleware(
    CORSMiddleware,
    allow_origins=_ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def q(sql, args=(), many=False):
    with closing(sqlite3.connect(DB)) as c:
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        cur = c.execute(sql, args)
        c.commit()
        rows = cur.fetchall()
    return rows if many else (rows[0] if rows else None)


with closing(sqlite3.connect(DB)) as _c:
    _c.execute("PRAGMA journal_mode=WAL")
    _c.executescript("""
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE, pw TEXT, salt TEXT, dev_id TEXT);
    CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER, created_at REAL);
    CREATE TABLE IF NOT EXISTS domains(id INTEGER PRIMARY KEY, user_id INTEGER, domain TEXT, token TEXT,
        verified INTEGER DEFAULT 0, method TEXT, UNIQUE(user_id, domain));
    CREATE TABLE IF NOT EXISTS scans(id TEXT PRIMARY KEY, user_id INTEGER, domain TEXT, ts REAL,
        score INTEGER, counts TEXT, finding_ids TEXT);
    CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, user_id INTEGER, action TEXT, domain TEXT, ts REAL);
    """)
    # Migrate: add created_at to sessions if it was created by an older schema
    cols = {row[1] for row in _c.execute("PRAGMA table_info(sessions)")}
    if "created_at" not in cols:
        _c.execute("ALTER TABLE sessions ADD COLUMN created_at REAL")
        _c.commit()


def log(uid, action, domain=""):
    q("INSERT INTO audit(user_id, action, domain, ts) VALUES(?,?,?,?)", (uid, action, domain, time.time()))


def hash_pw(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 200_000).hex()


def current_user(authorization: str = Header(default="")):
    token = authorization.removeprefix("Bearer ").strip()
    row = q("SELECT user_id FROM sessions WHERE token=?", (token,))
    if not row:
        raise HTTPException(401, "Please log in.")
    return row["user_id"]


def norm(d):
    d = re.sub(r"^https?://", "", d.strip().lower()).split("/")[0]
    host = d.split(":")[0]
    # Reject bare IPv4 literals (they have no dots-as-labels and are all digits/dots)
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        raise HTTPException(400, "Enter a domain name, not an IP address.")
    if not re.fullmatch(r"[a-z0-9.-]+(:\d{1,5})?", d) or not (host == "localhost" or "." in host):
        raise HTTPException(400, "Enter a valid domain, like example.com")
    # Validate port is within the legal range
    if ":" in d:
        port = int(d.split(":")[1])
        if not (1 <= port <= 65535):
            raise HTTPException(400, "Port must be between 1 and 65535.")
    return d


class Cred(BaseModel):
    email: str
    password: str


class DomainIn(BaseModel):
    domain: str


@app.get("/")
def home():
    return FileResponse(INDEX)


@app.post("/auth/register")
def register(c: Cred):
    email = c.email.strip().lower()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        raise HTTPException(400, "Use a valid email address.")
    if len(c.password) < 8:
        raise HTTPException(400, "Password must be at least 8 characters.")
    if len(c.password) > MAX_PASSWORD:
        raise HTTPException(400, f"Password must be at most {MAX_PASSWORD} characters.")
    # Rate limit: max 5 registrations with this email per hour (spam guard)
    recent = q("SELECT COUNT(*) AS n FROM audit WHERE action='register_attempt' AND domain=? AND ts>?",
                (email, time.time() - 3600))
    if recent["n"] >= 5:
        raise HTTPException(429, "Too many registration attempts. Try again later.")
    q("INSERT INTO audit(user_id, action, domain, ts) VALUES(?,?,?,?)", (0, "register_attempt", email, time.time()))
    if q("SELECT id FROM users WHERE email=?", (email,)):
        raise HTTPException(400, "That email is already registered.")
    salt = secrets.token_hex(16)
    q("INSERT INTO users(email, pw, salt, dev_id) VALUES(?,?,?,?)", (email, hash_pw(c.password, salt), salt, ""))
    log(q("SELECT id FROM users WHERE email=?", (email,))["id"], "register")
    return {"ok": True}


@app.post("/auth/login")
def login(c: Cred):
    # Rate limit: max 10 login attempts per email per minute
    recent = q("SELECT COUNT(*) AS n FROM audit WHERE action='login_attempt' AND domain=? AND ts>?",
                (c.email.strip().lower(), time.time() - 60))
    if recent["n"] >= 10:
        raise HTTPException(429, "Too many login attempts. Wait a minute and try again.")
    # Always log the attempt before checking credentials (counts failed attempts too)
    u = q("SELECT * FROM users WHERE email=?", (c.email.strip().lower(),))
    if u:
        log(u["id"], "login_attempt", c.email.strip().lower())
    # Reject oversized passwords before the expensive hash
    if len(c.password) > MAX_PASSWORD:
        raise HTTPException(401, "Email or password is incorrect.")
    if not (u and hmac.compare_digest(u["pw"], hash_pw(c.password, u["salt"]))):
        raise HTTPException(401, "Email or password is incorrect.")
    token = secrets.token_urlsafe(32)
    q("INSERT INTO sessions(token, user_id, created_at) VALUES(?,?,?)", (token, u["id"], time.time()))
    log(u["id"], "login")
    return {"token": token}


@app.post("/auth/logout")
def logout(uid: int = Depends(current_user), authorization: str = Header(default="")):
    token = authorization.removeprefix("Bearer ").strip()
    q("DELETE FROM sessions WHERE token=?", (token,))
    return {"ok": True}


def instructions(domain, token):
    if domain in DEMO and DEMO_MODE:
        return None
    host = domain.split(":")[0]
    return {"dns_name": f"_fortiscan.{host}", "dns_value": token,
            "file_url": f"https://{domain}/.well-known/fortiscan.txt", "file_value": token}


@app.post("/domains")
def add_domain(d: DomainIn, uid: int = Depends(current_user)):
    domain = norm(d.domain)
    if not q("SELECT id FROM domains WHERE user_id=? AND domain=?", (uid, domain)):
        q("INSERT INTO domains(user_id, domain, token) VALUES(?,?,?)", (uid, domain, "fs-verify-" + secrets.token_hex(12)))
        log(uid, "domain_added", domain)
    return {"domain": domain}


@app.get("/domains")
def list_domains(uid: int = Depends(current_user)):
    rows = q("SELECT * FROM domains WHERE user_id=? ORDER BY id", (uid,), many=True)
    return [{"domain": r["domain"], "verified": bool(r["verified"]), "method": r["method"],
             "demo": r["domain"] in DEMO and DEMO_MODE,
             "instructions": None if r["verified"] else instructions(r["domain"], r["token"])} for r in rows]


async def check_ownership(domain, token):
    import httpx
    host = domain.split(":")[0]
    try:
        import dns.resolver
        answers = await asyncio.to_thread(
            lambda: [r.to_text() for r in dns.resolver.resolve(f"_fortiscan.{host}", "TXT")])
        if any(token in a for a in answers):
            return "dns"
    except Exception:
        pass
    try:
        await asyncio.to_thread(scanner.guard_ip, host)
    except ValueError as e:
        raise HTTPException(400, str(e))
    for scheme in ("https", "http"):
        try:
            async with httpx.AsyncClient(timeout=8, headers={"User-Agent": scanner.UA}) as c:
                r = await c.get(f"{scheme}://{domain}/.well-known/fortiscan.txt")
            if r.status_code == 200 and token in r.text:
                return "file"
        except httpx.HTTPError:
            continue
    return None


@app.post("/verify")
async def verify(d: DomainIn, uid: int = Depends(current_user)):
    domain = norm(d.domain)
    row = q("SELECT * FROM domains WHERE user_id=? AND domain=?", (uid, domain))
    if not row:
        raise HTTPException(404, "Add the domain first.")
    method = "demo" if (domain in DEMO and DEMO_MODE) else await check_ownership(domain, row["token"])
    if not method:
        raise HTTPException(400, "Could not find the verification record yet. DNS changes can take a few minutes.")
    q("UPDATE domains SET verified=1, method=? WHERE id=?", (method, row["id"]))
    log(uid, f"verified_{method}", domain)
    return {"verified": True, "method": method}


def merge_ai(findings, out):
    used = False
    if out and isinstance(out.get("items"), list):
        by_id = {i.get("id"): i for i in out["items"] if isinstance(i, dict)}
        for f in findings:
            i = by_id.get(f["id"])
            if i and isinstance(i.get("plain"), str) and isinstance(i.get("fix"), str):
                f["plain"], f["fix"] = i["plain"][:500], i["fix"][:700]
                used = True
    return used


async def run_job(scan_id, uid, domain):
    st = RESULTS[scan_id]
    try:
        st["stage"] = "Scanning your site"
        base = DEMO.get(domain) if DEMO_MODE else None
        if not base:
            await asyncio.to_thread(scanner.guard_ip, domain.split(":")[0])
        findings = await scanner.scan(domain, base)
        s = scanner.score(findings)
        st["stage"] = "Writing plain-language explanations"
        out = await ai.explain(findings, s)
        ai_used = merge_ai(findings, out)
        summary = out.get("summary") if ai_used and isinstance(out.get("summary"), str) else (
            f"We found {len(findings)} issue(s). Fix the most severe ones first, then rescan." if findings
            else "No issues found by these checks. Keep scanning after every change.")
        ids = [f["id"] for f in findings]
        prev = q("SELECT score, finding_ids FROM scans WHERE user_id=? AND domain=? ORDER BY ts DESC LIMIT 1", (uid, domain))
        prev_ids = prev["finding_ids"].split(",") if prev and prev["finding_ids"] else []
        diff = {"new": [scanner.title_of(i) for i in ids if prev and i not in prev_ids],
                "fixed": [scanner.title_of(i) for i in prev_ids if prev and i not in ids]}
        counts = {k: sum(1 for f in findings if f["severity"] == k) for k in scanner.SEV_ORDER}
        q("INSERT INTO scans(id, user_id, domain, ts, score, counts, finding_ids) VALUES(?,?,?,?,?,?,?)",
          (scan_id, uid, domain, time.time(), s, ",".join(f"{k}:{v}" for k, v in counts.items()), ",".join(ids)))
        log(uid, "scan_completed", domain)
        st["report"] = {"scan_id": scan_id, "domain": domain, "score": s, "grade": scanner.grade(s),
                        "target": TARGET_SCORE, "summary": summary, "ai_used": ai_used, "findings": findings,
                        "diff": diff, "previous_score": prev["score"] if prev else None,
                        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        st["status"] = "done"
    except Exception as e:  # shown to the user, trimmed
        st.update(status="failed", error=str(e)[:200] or "Scan failed.")


@app.post("/scan")
async def start_scan(d: DomainIn, bg: BackgroundTasks, uid: int = Depends(current_user)):
    domain = norm(d.domain)
    row = q("SELECT verified FROM domains WHERE user_id=? AND domain=?", (uid, domain))
    if not row or not row["verified"]:
        raise HTTPException(403, "Verify that you own this domain before scanning it.")
    recent = q("SELECT COUNT(*) AS n FROM audit WHERE user_id=? AND action='scan_started' AND ts>?", (uid, time.time() - 60))
    if recent["n"] >= 3:
        raise HTTPException(429, "Too many scans. Wait a minute and try again.")
    now = time.time()
    for k in [k for k, v in RESULTS.items() if now - v["ts"] > 3600]:
        del RESULTS[k]
    scan_id = secrets.token_hex(8)
    RESULTS[scan_id] = {"status": "running", "stage": "Starting", "user": uid, "ts": now}
    log(uid, "scan_started", domain)
    bg.add_task(run_job, scan_id, uid, domain)
    return {"scan_id": scan_id}


@app.get("/scan/{scan_id}")
def scan_status(scan_id: str, uid: int = Depends(current_user)):
    st = RESULTS.get(scan_id)
    if not st or st["user"] != uid:
        raise HTTPException(404, "Scan not found. Reports are kept in memory for one hour.")
    return {k: v for k, v in st.items() if k not in ("user", "ts")}


@app.get("/report/{scan_id}")
def report(scan_id: str, uid: int = Depends(current_user)):
    st = scan_status(scan_id, uid)
    if st.get("status") != "done":
        raise HTTPException(409, "Scan not finished.")
    return st["report"]


@app.get("/history")
def history(domain: str, uid: int = Depends(current_user)):
    rows = q("SELECT ts, score, counts FROM scans WHERE user_id=? AND domain=? ORDER BY ts", (uid, norm(domain)), many=True)
    result = []
    for r in rows:
        # Safely parse "key:value,key:value" — skip any malformed pairs
        counts = {}
        for part in (r["counts"] or "").split(","):
            if ":" in part:
                k, v = part.split(":", 1)
                counts[k] = v
        result.append({"ts": r["ts"], "score": r["score"], "counts": counts})
    return result


@app.get("/audit")
def audit(uid: int = Depends(current_user)):
    rows = q("SELECT action, domain, ts FROM audit WHERE user_id=? ORDER BY id DESC LIMIT 15", (uid,), many=True)
    return [{"action": r["action"], "domain": r["domain"], "ts": r["ts"]} for r in rows]
