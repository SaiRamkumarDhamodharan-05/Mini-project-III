# Deploying PhishGuard to Render

Three services, all on Render's free tier:

| Service | Runtime | What it is | Entry point |
|---|---|---|---|
| `phishguard-flask-url` | Python 3.11.9 | RandomForest URL classifier, 14 features, 94.48% | `gunicorn app:app` |
| `phishguard-flask-text` | Python 3.11.9 | RandomForest email/SMS classifier, 15 features, 93.72% | `gunicorn app_text:app` |
| `phishguard-app` | Node 20 | Express frontend + auth, proxies to both Flask services | `npm start` |

The Node service is the only one users visit. It calls the two Flask services
server-to-server over HTTPS.

---

## Step 0 — Rotate the leaked MongoDB password (do this first)

The password `lAqm8tO8kLxj93GB` was committed to this repository's git history
(commits `944abca` and `1e22205`, in `server.js` and `app.py`). It is public.

1. MongoDB Atlas → **Database Access** → your user → **Edit** → **Edit Password**
   → Autogenerate → **Update User**.
2. Copy the new connection string. You will paste it into Render, not into any file.

Rewriting git history is optional and messy on a shared repo; rotating the
password is what actually closes the hole.

---

## Step 1 — MongoDB Atlas network access

Render's free tier does not give you a static outbound IP, so Atlas must accept
connections from anywhere.

Atlas → **Network Access** → **Add IP Address** → **Allow Access from Anywhere**
(`0.0.0.0/0`) → Confirm.

Your connection string should look like:

```
mongodb+srv://<user>:<new-password>@phishguard.6sms1pc.mongodb.net/phishguard?retryWrites=true&w=majority&appName=Phishguard
```

Note `/phishguard` before the `?` — that names the database. Without it Mongoose
writes to `test`.

---

## Step 2 — Push this branch

```bash
git add -A
git commit -m "Render deployment: env-driven config, optional Google OAuth, 3-service blueprint"
git push origin render_dep
```

---

## Step 3 — Deploy the Blueprint

Render Dashboard → **New** → **Blueprint** → select this repo → branch
`render_dep`. Render reads `render.yaml` and creates all three services.

It will prompt you for the values marked `sync: false`:

| Prompt | Value |
|---|---|
| `MONGODB_URI` (on `phishguard-app`) | your new Atlas string |
| `MONGODB_URI` (on `phishguard-flask-url`) | the same string |
| `GOOGLE_CLIENT_ID` | from Google Cloud Console, or leave blank |
| `GOOGLE_CLIENT_SECRET` | from Google Cloud Console, or leave blank |

`SESSION_SECRET` is auto-generated. Leaving the Google values blank is fine —
sign-in with email/password still works and `/auth/google` returns a clean 503.

**If a service name is already taken** on Render, rename it in `render.yaml`
(e.g. `phishguard-flask-url-sai`) **and** update the matching `FLASK_URL` /
`FLASK_TEXT_URL` / `ALLOWED_ORIGINS` / `GOOGLE_CALLBACK_URL` values, then push again.

---

## Step 4 — Deploy order and first boot

Render builds all three at once. The Node service may log
`flask_ai: offline` on its first health check because the Flask services are
still installing scikit-learn. That is expected — it resolves once they finish.

Watch for these lines in the logs:

- `phishguard-flask-url`: `✓ Loaded RandomForest model with 14 features` / `Accuracy: 0.9448`
- `phishguard-flask-text`: `✓ Loaded RandomForest model` / `Accuracy: 0.9372`
- `phishguard-app`: `✓ MongoDB connected successfully` then `Listening on port ...`

---

## Step 5 — Verify

```bash
curl https://phishguard-flask-url.onrender.com/health
curl https://phishguard-flask-text.onrender.com/health
curl https://phishguard-app.onrender.com/api/health
```

The last one should report all three of `nodejs`, `mongodb`, `flask_ai` as `online`.

Then in a browser, open `https://phishguard-app.onrender.com`, sign up, and scan
a URL and a message.

---

## Step 6 — Google OAuth (optional)

Google Cloud Console → **APIs & Services** → **Credentials** → your OAuth 2.0
Client ID → **Authorized redirect URIs** → add:

```
https://phishguard-app.onrender.com/auth/google/callback
```

Then set `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` and `GOOGLE_CALLBACK_URL`
on the `phishguard-app` service and redeploy. The callback URI must match the
env var character for character, including `https` and no trailing slash.

---

## Free-tier behaviour you should expect

Services sleep after 15 minutes idle. The first request afterwards takes
**30–60 seconds** while the container wakes, and the URL scanner has to wake
*two* containers. The frontend's axios timeouts are set to 120 s to absorb this,
but tell your demo audience to load the page a minute before you present, or
hit `/api/health` on all three services to warm them.

Free instances have 512 MB RAM. The URL model uses roughly 190 MB once loaded,
which fits, but only with `--workers 1` (already set in `render.yaml`). Do not
raise the worker count on the free plan.

---

## Known limitations in this deployment

**Selenium is disabled in production.** `features.py` used Selenium as a
fallback when a site returns 403. Render's Python runtime has no Chrome binary,
so the import is now guarded and the fallback is skipped. Feature extraction
falls back to plain HTTP requests. All 14 features still get extracted; a
handful of bot-protected sites will just produce weaker `Request_URL` /
`URL_of_Anchor` / `Links_in_tags` signals. Selenium still works locally if you
have it installed.

**WHOIS lookups are slow.** `age_of_domain` and `Domain_registeration_length`
do live WHOIS queries over port 43. Some TLDs rate-limit and these can take
several seconds. This is why the gunicorn timeout is 180 s.

---

## Troubleshooting

**Build fails compiling scipy / scikit-learn**
The Python version is not 3.11. Confirm `runtime.txt` says `python-3.11.9` and
the `PYTHON_VERSION` env var is `3.11.9`. On 3.13 there are no prebuilt wheels
and pip tries to compile from source, which needs gfortran.

**`Cannot find module` or `Missing script: start` on the Node service**
`package.json` must contain `"scripts": {"start": "node server.js"}`. It does now.

**`OAuth2Strategy requires a clientID option`, service exits immediately**
You set `GOOGLE_CLIENT_ID` but not `GOOGLE_CLIENT_SECRET`, or vice versa.
Set both or neither.

**`MongoServerError: bad auth`**
The password in `MONGODB_URI` is wrong, or contains characters that need
URL-encoding (`@` → `%40`, `#` → `%23`, `/` → `%2F`).

**`MongooseServerSelectionError` / connection timeout**
Atlas Network Access does not include `0.0.0.0/0`.

**URL scan returns 503 `AI service not configured`**
`FLASK_URL` is unset on `phishguard-app`, or points at a service name that
doesn't exist.

**URL scan hangs then fails**
The Flask service is cold-starting. Retry once; it should be fast the second time.

**`sklearn` version warning in the logs**
Harmless, as long as it's a warning. The models were trained with
scikit-learn 1.7.1 and `requirements.txt` pins that exact version, so it should
not appear at all.

---

## Running locally after these changes

Nothing hardcodes localhost any more, but the dev defaults still point there,
so local development is unchanged:

```bash
# terminal 1
python app.py                 # :7000

# terminal 2
python app_text.py            # :5002

# terminal 3
npm install
node server.js                # :3000
```

Set `MONGODB_URI` in a local `.env` (see `.env.example`) or run `mongod`.
