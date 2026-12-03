# CyberGuard Cloud (account server)
One account (email OR phone number) and one protection ON/OFF switch for all of a person's devices.
Run locally:  pip install -r requirements.txt  &&  python server.py      (http://localhost:8000)
Test:         python test_server.py
Deploy (free tier, e.g. Render): push this folder to GitHub -> New Web Service -> Build: pip install -r requirements.txt -> Start: gunicorn server:app
  Set CORS_ORIGIN if you want to restrict browsers. Always use the https:// address in the extension.
API: POST /api/register, POST /api/login, GET/PUT /api/protection, POST/GET /api/events, GET /api/health
Notes: SQLite is fine for a demo; on free hosts the file can reset, so use a persistent disk or Postgres for real use. Phone login uses a password
(a real SMS one-time-code needs an SMS provider such as Twilio). Passwords are hashed; add HTTPS and rate limits before real use.
