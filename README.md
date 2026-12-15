# Mock Mastercard DPC issuer + CIF (TEST ONLY)

Lets you test the whole Add-a-Mastercard flow without Mastercard.

## Run
    pip install -r requirements.txt
    PUBLIC_BASE_URL=https://<your-https-address> python server.py      # port 8080, or set PORT

The wallet needs an https address. Easiest: run locally and expose it with a tunnel, e.g.
    cloudflared tunnel --url http://localhost:8080      (or: ngrok http 8080)
Use the https address it prints as PUBLIC_BASE_URL (restart the server with it).

## In the wallet
Set the CIF URL to   <PUBLIC_BASE_URL>/cif
Tap "Add a Mastercard" -> the mock CIF opens -> tap "Simulate: card verified" -> the wallet gets an offer
that points at this server and runs token -> nonce -> credential for real.

## What it simulates (all on by default; switch off with =0)
- MOCK_CHALLENGE=1        metadata lists challenge_endpoint; the token request should carry the challenge claim
- MOCK_TOKEN_NONCE=1      token endpoint first answers 400 use_dpop_nonce
- MOCK_CRED_NONCE_401=1   credential endpoint first answers 401 use_dpop_nonce (RFC 9449 s9)
- MOCK_ANON=0             pre-authorized_grant_anonymous_access_supported (set 1 to skip client attestation)
- CARD_ART_URL=https://...  card art in the offer's display block (the wallet only loads https)

## Check the mock itself (no phone)
    python simulate_wallet.py http://localhost:8080

## Limits
Signatures (DPoP, proofs, attestation) are NOT verified; the credential is signed by a throwaway key.
Enable the wallet's "allow untrusted issuer" developer option if the trust check blocks it.
Watch the server console: it logs which steps the wallet performed.

## Deploy on Render (free, no tunnel needed)
1. Put these files in a GitHub repo.  2. Render: New > Web Service > connect the repo.
3. Language Python 3 | Build: pip install -r requirements.txt | Start: gunicorn server:app --workers 1 --threads 4 | Free instance.
4. When live, open <your-service-url>/.well-known/openid-credential-issuer: "credential_issuer" must equal your service URL.
   If it shows localhost, add the environment variable PUBLIC_BASE_URL = your service URL and redeploy.
5. CIF URL in the wallet: <your-service-url>/cif
Keep --workers 1: codes and tokens are kept in memory. Free instances sleep after ~15 min idle (about 60 s to wake) and forget everything on restart.
