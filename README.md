# FortiScan

A free security scanner for non-technical startup founders. It checks a website you own for the weaknesses attack bots look for, explains each finding in plain language, gives a score, and lets you rescan until you reach the goal.

Built for CYBERGs 5.0 (Week 4 prototype).

## How it works
1. Create an account and add a site.
2. Prove you own it (DNS TXT record or a text file on the site).
3. FortiScan runs non-intrusive checks: HTTPS and certificate, security headers, CORS, cookies, version leaks, exposed files such as `.env` and `.git`.
4. An AI model (Gemini) rewrites the findings in plain language. If the AI is unavailable, built-in explanations are used.
5. Fix the issues and rescan. Score history shows your progress.

Privacy: raw scan results are kept in memory for one hour only. The database stores accounts, an activity log, and each scan's score and finding IDs.

## Run it (Linux or macOS)
Requirements: Python 3.10+, Docker.

```bash
git clone treasureakomolafe94-del/fortiscan
cd <repo folder>

# 1. Backend
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cd ..

# 2. Settings
cp .env.example .env
# Open .env and add your own Gemini API key (free at aistudio.google.com).
# The app also works with the key left empty: it uses the built-in explanations.

# 3. Practice target (deliberately vulnerable, local only)
docker run -d --name juice-shop -p 127.0.0.1:3000:3000 bkimminich/juice-shop

# 4. Start FortiScan
cd backend
uvicorn main:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000, create an account, click **Use demo target**, then **Scan now**.

## Before and after demo
`hardened.conf` puts a small nginx proxy in front of Juice Shop that fixes several issues, so a rescan shows the score rise.

```bash
# Run a first scan of the vulnerable app, then:
docker stop juice-shop && docker rm juice-shop
docker run -d --name juice-shop -p 127.0.0.1:3100:3000 bkimminich/juice-shop
docker run -d --name juice-hardened -p 127.0.0.1:3000:80 \
  --add-host=host.docker.internal:host-gateway \
  -v "$PWD/hardened.conf":/etc/nginx/conf.d/default.conf:ro nginx:alpine
# Scan localhost:3000 again.
```

To reset: `docker rm -f juice-hardened juice-shop`, then run step 3 again.

## Safety
- Only scans domains the user has proven they own.
- Rate limited, and refuses private or internal addresses.
- Checks are plain GET requests with no exploitation.
- Demo target mode (`DEMO_MODE=1`) is for local use only. Set `DEMO_MODE=0` anywhere else.
- Never commit `.env`. It is listed in `.gitignore`.

## Team
Group H, CYBERGs 5.0.
## Akomolafe Emmanuel Treasure
## Nasir Khalilurahman Adewale Semako, 
## Emmanuel Hayford

## Roadmap
Phishing and message checker, heavier scanners (ZAP, Nuclei), scheduled rescans, PDF export, team workspaces, email verification.
