# ZKAuth — educational Schnorr authentication demo

Python 3.10+ and a modern desktop browser required.

```
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
python app.py
```
Open https://localhost:5000. The development server uses a self-signed certificate; use a locally trusted certificate for meaningful TLS testing. Do not bypass certificate warnings on public websites. Register a unique username, save the 32-byte .zkey file, then select it and authenticate. The download is initiated before registration confirmation to reduce the risk of creating an account without a key; if registration fails, discard the unused file. There is no recovery mechanism.

Registration and login both use interactive Schnorr: R=kG, server challenge c, s=(k+cd) mod n, verification sG=R+cQ. Registration stores Q only after proof of possession. Login uses the registered Q. The file is read locally, never submitted. Mutable buffers are randomized then zeroed; BigInt and Blob copies cannot be guaranteed erased.

Controls: strict CSP, same-origin and CSRF checks, secure HttpOnly SameSite cookies, bounded input, parameterized SQL, point/scalar validation, secure random scalars, 60-second single-use challenges consumed atomically, per-IP rate limit (30 POSTs/minute), session rotation and logout.

Limitations: plaintext key theft and phishing remain possible; malicious same-origin code, malware and browser memory extraction are not fully mitigated. Handwritten ECC is variable-time and not audited. No email ownership verification or recovery. Educational prototype; production requires audited cryptography, trusted TLS and a deployment security review. Basic Schnorr provides honest-verifier zero knowledge, not a general malicious-verifier guarantee.

Testing: python -m unittest -v test_app.py. These tests require installed dependencies. Browser end-to-end testing is separate.

## Deploy to Render Free + Supabase Free
1. Create a dedicated free Supabase project. In Connect, select Session pooler and copy its PostgreSQL URI. Replace the password placeholder with the database password (URL-encode reserved characters). Keep this URI secret.
2. In Render create a Blueprint from this repository. The blueprint selects the free web service, no disk, and generates ZKAUTH_SECRET. Supply DATABASE_URL when prompted. Alternatively create a free Python web service manually using the build/start commands in render.yaml and both environment variables.
3. The backend requires DATABASE_URL on Render, uses TLS (sslmode=require), and creates its application tables in a separate zkauth schema. Do not expose this schema through the Supabase Data API or grant anon/authenticated roles access. Supabase Auth is not used. For stronger TLS identity verification configure the provider CA and verify-full before production use.
4. RENDER_EXTERNAL_URL is used for exact Origin checks; for a custom domain set ZKAUTH_ORIGIN to its HTTPS origin without a trailing slash. Free service cold starts and Supabase inactivity pauses may affect availability. Review provider quotas.
5. Local development without DATABASE_URL still uses SQLite. The included tests deliberately use isolated temporary SQLite and never delete hosted database data. PostgreSQL integration and browser tests must be run separately against a disposable project. Existing SQLite data is not automatically migrated.

After login /dashboard displays account details, a per-user multi-note workspace and the last ten successful login events. All protected routes check a server-side session with a 30-minute absolute lifetime. Logout revokes that session in the database. This supersedes the earlier signed-cookie-only session limitation. Stolen live cookies remain usable until revoked or expired. No production audit or browser end-to-end test has been performed.

## Workspace demo
Visit /register, download the key, then /login. Open /notes to create, edit and delete notes with UTC timestamps. /activity shows recent logins. Existing single notes migrate once with unknown original timestamps. Notes are not end-to-end encrypted. Test wrong-key rejection, logout, and isolation between two accounts. The updated tests have not yet been executed.
