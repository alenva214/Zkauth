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

Limitations: plaintext key theft and phishing remain possible; malicious same-origin code, malware and browser memory extraction are not fully mitigated. Handwritten ECC is variable-time and not audited. Flask signed-cookie sessions are not centrally revocable; a copied authenticated cookie can remain valid until expiry even after logout. No email ownership verification or recovery. Local development only; production requires audited cryptography, trusted TLS, server-side revocable sessions and a deployment security review. Basic Schnorr provides honest-verifier zero knowledge, not a general malicious-verifier guarantee.

Testing: python -m unittest -v test_app.py. These tests require installed dependencies. Browser end-to-end testing is separate.

## Deploy to Render
Push the contents of this directory (including render.yaml) to a GitHub repository. In Render choose New > Blueprint and select that repository. Review the paid Starter web service and 1 GB persistent disk before approving. The blueprint generates a stable Flask signing secret and places SQLite at /var/data/zkauth.db. Render terminates HTTPS; Gunicorn listens on $PORT over internal HTTP. RENDER_EXTERNAL_URL is used for exact Origin checks; for a custom domain set ZKAUTH_ORIGIN to its HTTPS origin (no trailing slash). Do not expose Gunicorn directly outside the trusted Render proxy. Use one service instance; SQLite WAL files must remain on the same disk. Free web services cannot use persistent disks; a free ephemeral SQLite deployment loses data on filesystem replacement. Back up using SQLite's online backup API, not by copying only the live database file. File permissions are restricted, but notes and public keys are not application-level encrypted. Never commit database or private key files.

After login /dashboard displays account details, a per-user editable note and the last ten successful login events. All protected routes check a server-side session with a 30-minute absolute lifetime. Logout revokes that session in SQLite. This supersedes the earlier signed-cookie-only session limitation. Stolen live cookies remain usable until revoked or expired. No production audit or browser end-to-end test has been performed.
