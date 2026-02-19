# Anonymous Touch ID / WebAuthn — 1-Time CAPTCHA PoC

Proof of concept: use Touch ID / WebAuthn as a **one-time CAPTCHA gate** for protected actions. Each verification yields a short-lived token; once consumed, the user must verify again.

What this demo stores:
- random anonymous `user.id`
- credential ID (in-memory)
- challenge state (in-memory)
- session ID in browser `localStorage`
- short-lived one-time human tokens (in-memory)

What it does not store:
- email
- real name
- biometric data
- Apple ID

## Run API server

```bash
GOCACHE=/tmp/gocache go run main.go
```

The API server runs at `http://localhost:8080`.

## Use it

Option A (same origin):
- Open `http://localhost:8080`

Option B (Live Server or other host):
- Serve `web/index.html` anywhere
- Set API base input to `http://localhost:8080`
- Or open page with `?api=http://localhost:8080`
- Open frontend on `http://localhost:...` (not `127.0.0.1` and not LAN IP)
- IP-host pages often trigger: `SecurityError: The effective domain of the document is not a valid domain`

This avoids the 405 from static-only servers, because all WebAuthn API calls go to the Go backend.

## Flow

One button: `Verify Human (Touch ID)`
- first click: silently creates an anonymous credential
- next clicks: performs assertion for human verification
- each successful verification returns a one-time `humanToken` (TTL 120s)
- `Call Protected Action` consumes that token at `/api/protected/demo`
- after token use, user must verify again (CAPTCHA-like gate)

![Main UI](images/1.png)

![Touch ID prompt](images/2.png)

![Verification success](images/3.png)

![Protected action (token consumed)](images/4.png)

## Important demo limitation

This demo intentionally checks only:
- challenge match
- origin match
- expected WebAuthn operation type

Production systems must also verify cryptographic proof (authenticator data, signature, and stored public key).

## Practical expectation

This significantly raises bot cost compared to normal CAPTCHA because each protected action needs fresh user presence/verification, but it is not a silver bullet against malware or advanced on-device automation.
