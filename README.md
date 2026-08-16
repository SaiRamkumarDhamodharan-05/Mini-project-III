# PhishGuard

Detects phishing in **URLs** and **email/SMS messages** using two Random Forest models.

**🔗 Live:** https://phishguard-app-abt0.onrender.com
*(free hosting — first load takes ~30s to wake up)*

| Model | Features | Accuracy |
|---|---|---|
| URL | 14 | 94.48% |
| Email/SMS | 15 | 93.72% |

**Stack:** Node.js · Express · MongoDB Atlas · Passport · Flask · scikit-learn

**Architecture:** three services — an Express frontend with authentication, plus two Flask inference APIs it calls server-to-server. Deployed on Render via `render.yaml`.

Scans are saved per user and shown on a dashboard with a running phishing rate.

### Not implemented
- Google sign-in (code exists, credentials not configured)
- Email format validation / verification emails

Setup and deployment steps: [`RENDER_DEPLOYMENT.md`](RENDER_DEPLOYMENT.md)
