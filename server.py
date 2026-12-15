"""
Mock Mastercard DPC issuer + CIF, for testing the Data Wallet WITHOUT Mastercard. TEST ONLY.

It behaves like the Mastercard setup in the integration overview:
  CIF page  ->  credential offer (pre-authorised code)  ->  challenge endpoint -> token (DPoP)
  -> nonce endpoint -> credential endpoint -> SD-JWT of type com.emvco.payment_card
and it deliberately makes the wallet exercise the new SDK paths:
  * token endpoint answers 400 use_dpop_nonce first          (MOCK_TOKEN_NONCE=1)
  * credential endpoint answers 401 use_dpop_nonce first     (MOCK_CRED_NONCE_401=1)
  * metadata lists challenge_endpoint                        (MOCK_CHALLENGE=1)
It does NOT verify signatures. Never use it for anything real.

Run:  pip install flask cryptography
      PUBLIC_BASE_URL=https://<your https tunnel/host> python server.py
CIF URL to put in the wallet:  <PUBLIC_BASE_URL>/cif
"""
import base64, hashlib, json, os, secrets, time, uuid
from flask import Flask, Response, jsonify, request
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

PORT = int(os.environ.get("PORT", "8080"))
# On Render the service address is provided as RENDER_EXTERNAL_URL; otherwise set PUBLIC_BASE_URL yourself.
BASE = (os.environ.get("PUBLIC_BASE_URL") or os.environ.get("RENDER_EXTERNAL_URL") or f"http://localhost:{PORT}").rstrip("/")
if BASE.startswith("http://localhost"): print("WARNING: PUBLIC_BASE_URL not set, offers will point at", BASE, flush=True)
def flag(name, default="1"): return os.environ.get(name, default) == "1"
MOCK_CHALLENGE = flag("MOCK_CHALLENGE")
MOCK_TOKEN_NONCE = flag("MOCK_TOKEN_NONCE")
MOCK_CRED_NONCE_401 = flag("MOCK_CRED_NONCE_401")
MOCK_ANON = flag("MOCK_ANON", "0")          # pre-authorized_grant_anonymous_access_supported
CARD_ART_URL = os.environ.get("CARD_ART_URL", "")  # must be https to be shown by the wallet
CONFIG_ID = "com.emvco.dpc_sdjwt"
VCT = "com.emvco.payment_card"

app = Flask(__name__)
print(f"Mock DPC issuer base={BASE}", flush=True)
ISSUER_KEY = ec.generate_private_key(ec.SECP256R1())
KID = "mock-dpc-issuer-key-1"
TOKEN_DPOP_NONCE = secrets.token_urlsafe(12)
CRED_DPOP_NONCE = secrets.token_urlsafe(12)   # a different server-side nonce for the credential endpoint

codes, tokens, challenges = {}, {}, set()

def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def unb64u(s): return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
def jwt_parts(token):
    h, p, _ = token.split(".")
    return json.loads(unb64u(h)), json.loads(unb64u(p))
def public_jwk(key, kid=None):
    n = key.public_key().public_numbers()
    jwk = {"kty": "EC", "crv": "P-256", "x": b64u(n.x.to_bytes(32, "big")), "y": b64u(n.y.to_bytes(32, "big"))}
    if kid: jwk.update({"kid": kid, "use": "sig", "alg": "ES256"})
    return jwk
def sign_jwt(header, payload):
    si = b64u(json.dumps(header, separators=(",", ":")).encode()) + "." + b64u(json.dumps(payload, separators=(",", ":")).encode())
    r, s = decode_dss_signature(ISSUER_KEY.sign(si.encode(), ec.ECDSA(hashes.SHA256())))
    return si + "." + b64u(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
def log(*a): print(time.strftime("%H:%M:%S"), *a, flush=True)

def dpop_nonce_error(nonce):
    resp = jsonify({"error": "use_dpop_nonce", "error_description": "Authorization server requires nonce in DPoP proof"})
    resp.headers["DPoP-Nonce"] = nonce
    return resp

def dpop_claims():
    h = request.headers.get("DPoP")
    if not h: return None
    try: return jwt_parts(h)[1]
    except Exception: return None

# ---------------------------------------------------------------- metadata
@app.get("/.well-known/openid-credential-issuer")
def issuer_metadata():
    return jsonify({
        "credential_issuer": BASE,
        "credential_endpoint": f"{BASE}/credential",
        "nonce_endpoint": f"{BASE}/nonce",
        "display": [{"name": "Mock Mastercard DPC issuer", "locale": "en-US"}],
        "credential_configurations_supported": {CONFIG_ID: {
            "format": "dc+sd-jwt", "scope": "payment-credentials:issuance", "vct": VCT,
            "cryptographic_binding_methods_supported": ["jwk"],
            "credential_signing_alg_values_supported": ["ES256"],
            "proof_types_supported": {"jwt": {"proof_signing_alg_values_supported": ["ES256"]}},
            "display": [{"name": "Mastercard", "locale": "en-US", "background_color": "#1b1f3b", "text_color": "#ffffff"}],
            "credential_metadata": {"display": [{"name": "Mastercard", "locale": "en-US",
                                                 "background_color": "#1b1f3b", "text_color": "#ffffff"}]},
        }},
    })

@app.get("/.well-known/oauth-authorization-server")
@app.get("/.well-known/openid-configuration")
def as_metadata():
    md = {
        "issuer": BASE, "token_endpoint": f"{BASE}/token", "jwks_uri": f"{BASE}/.well-known/jwks.json",
        "grant_types_supported": ["urn:ietf:params:oauth:grant-type:pre-authorized_code"],
        "dpop_signing_alg_values_supported": ["ES256"],
        "token_endpoint_auth_methods_supported": ["attest_jwt_client_auth", "none"],
        "pre-authorized_grant_anonymous_access_supported": MOCK_ANON,
        "response_types_supported": ["token"],
    }
    if MOCK_CHALLENGE: md["challenge_endpoint"] = f"{BASE}/challenge"
    return jsonify(md)

@app.get("/.well-known/jwks.json")
def jwks(): return jsonify({"keys": [public_jwk(ISSUER_KEY, KID)]})

# ---------------------------------------------------------------- CIF + offer
def new_offer():
    code = "mock-" + secrets.token_urlsafe(24)
    codes[code] = {"exp": time.time() + 600, "used": False}
    card = {"last_four": "1234", "network_branding": {"network": "mastercard", "branding": {"name": "Mastercard"}}}
    if CARD_ART_URL: card["card_art"] = [{"theme": "DEFAULT", "image_url": CARD_ART_URL}]
    return {"credential_issuer": BASE, "credential_configuration_ids": [CONFIG_ID],
            "grants": {"urn:ietf:params:oauth:grant-type:pre-authorized_code": {"pre-authorized_code": code}},
            "display": [{"locale": "en-US", "card": card}]}

@app.get("/offer")
def offer(): return jsonify(new_offer())

CIF_HTML = """<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Mock Mastercard CIF</title><style>body{font-family:system-ui;margin:0;padding:20px;background:#f5f5f5}
button{margin-top:16px;padding:12px;font-size:15px;width:100%;border:0;border-radius:8px}#ok{background:#eb001b;color:#fff}#no{background:#ddd}
input{width:100%;padding:10px;box-sizing:border-box;margin-top:4px}</style></head><body>
<h2>Mock Mastercard CIF &mdash; TEST ONLY</h2><p>Stands in for card entry and 3DS. Do not enter real card data.</p>
<label>Callback URL<input id="cb"></label>
<button id="ok">Simulate: card verified, return offer</button><button id="no">Simulate: cancel</button><p id="err" style="color:#b00020"></p>
<script>
const q=new URLSearchParams(location.search),cb=document.getElementById('cb');cb.value=q.get('callback_url')||'datawallet://callback';
const go=p=>{const c=cb.value.trim();location.href=c+(c.includes('?')?'&':'?')+new URLSearchParams(p).toString()};
document.getElementById('ok').onclick=async()=>{try{const o=await (await fetch('offer')).json();go({credential_offer:JSON.stringify(o)})}catch(e){document.getElementById('err').textContent=e}};
document.getElementById('no').onclick=()=>go({error:'access_denied'});
</script></body></html>"""

@app.get("/cif")
def cif(): return Response(CIF_HTML, mimetype="text/html")

# ---------------------------------------------------------------- challenge / token / nonce
@app.post("/challenge")
def challenge():
    c = secrets.token_urlsafe(24); challenges.add(c)
    log("challenge issued")
    resp = jsonify({"attestation_challenge": c})
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["DPoP-Nonce"] = TOKEN_DPOP_NONCE   # section 6.3: the wallet must use it in its next DPoP proof
    return resp

@app.post("/token")
def token():
    log("token request; client attestation headers:",
        bool(request.headers.get("OAuth-Client-Attestation")), bool(request.headers.get("OAuth-Client-Attestation-PoP")))
    if request.form.get("grant_type") != "urn:ietf:params:oauth:grant-type:pre-authorized_code":
        return jsonify({"error": "unsupported_grant_type"}), 400
    claims = dpop_claims()
    if claims is None: return jsonify({"error": "invalid_dpop_proof", "error_description": "DPoP header missing"}), 400
    if MOCK_TOKEN_NONCE and claims.get("nonce") != TOKEN_DPOP_NONCE:
        log("  -> 400 use_dpop_nonce"); return dpop_nonce_error(TOKEN_DPOP_NONCE), 400
    if MOCK_CHALLENGE and request.headers.get("OAuth-Client-Attestation-PoP"):
        try:
            ch = jwt_parts(request.headers["OAuth-Client-Attestation-PoP"])[1].get("challenge")
            log("  PoP challenge claim:", "present" if ch in challenges else ("present but unknown" if ch else "MISSING"))
            if ch in challenges: challenges.discard(ch)
        except Exception as e: log("  could not read PoP:", e)
    entry = codes.get(request.form.get("pre-authorized_code", ""))
    if not entry or entry["used"] or entry["exp"] < time.time():
        return jsonify({"error": "invalid_grant", "error_description": "unknown, used or expired code"}), 400
    entry["used"] = True
    at = "mock-at-" + secrets.token_urlsafe(24)
    tokens[at] = {"exp": time.time() + 300}
    log("  -> token issued")
    resp = jsonify({"access_token": at, "token_type": "DPoP", "expires_in": 300})
    resp.headers["DPoP-Nonce"] = TOKEN_DPOP_NONCE
    resp.headers["Cache-Control"] = "no-store"
    return resp

@app.post("/nonce")
def nonce():
    log("nonce request")
    resp = jsonify({"c_nonce": secrets.token_urlsafe(16)})
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["DPoP-Nonce"] = CRED_DPOP_NONCE
    return resp

# ---------------------------------------------------------------- credential
def holder_jwk(proof_jwt):
    header, _ = jwt_parts(proof_jwt)
    if "jwk" in header: return header["jwk"]
    kid = header.get("kid", "")
    if kid.startswith("did:jwk:"):
        return json.loads(unb64u(kid[len("did:jwk:"):].split("#")[0]))
    raise ValueError("proof has neither jwk nor did:jwk kid")

def sd_jwt(holder):
    now = int(time.time())
    claims = {"card_id": str(uuid.uuid4()), "last_four": "1234", "network": "mastercard"}
    discs, digests = [], []
    for k, v in claims.items():
        d = b64u(json.dumps([secrets.token_urlsafe(12), k, v], separators=(",", ":")).encode())
        discs.append(d); digests.append(b64u(hashlib.sha256(d.encode()).digest()))
    payload = {"iss": BASE, "iat": now, "exp": now + 365 * 24 * 3600, "vct": VCT,
               "cnf": {"jwk": holder}, "_sd": digests, "_sd_alg": "sha-256"}
    jwt = sign_jwt({"alg": "ES256", "typ": "dc+sd-jwt", "kid": KID}, payload)
    return jwt + "~" + "~".join(discs) + "~"

@app.post("/credential")
def credential():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("DPoP ") or auth[5:] not in tokens:
        r = Response(json.dumps({"error": "invalid_token"}), 401, mimetype="application/json")
        r.headers["WWW-Authenticate"] = 'DPoP error="invalid_token", algs="ES256"'; return r
    claims = dpop_claims()
    if claims is None: return jsonify({"error": "invalid_dpop_proof"}), 400
    if MOCK_CRED_NONCE_401 and claims.get("nonce") != CRED_DPOP_NONCE:
        # RFC 9449 section 9: a resource server answers 401 + WWW-Authenticate, usually with no JSON body
        log("  credential -> 401 use_dpop_nonce")
        r = Response("", 401); r.headers["WWW-Authenticate"] = 'DPoP error="use_dpop_nonce", algs="ES256"'
        r.headers["DPoP-Nonce"] = CRED_DPOP_NONCE; return r
    body = request.get_json(silent=True) or {}
    log("credential request keys:", sorted(body.keys()))
    proofs = (body.get("proofs") or {}).get("jwt") or ([body["proof"]["jwt"]] if (body.get("proof") or {}).get("jwt") else [])
    if not proofs: return jsonify({"error": "invalid_proof", "error_description": "no proof"}), 400
    try: creds = [{"credential": sd_jwt(holder_jwk(p))} for p in proofs]
    except Exception as e: return jsonify({"error": "invalid_proof", "error_description": str(e)}), 400
    log(f"  -> issued {len(creds)} SD-JWT credential(s)")
    resp = jsonify({"credentials": creds, "credential": creds[0]["credential"]})
    resp.headers["DPoP-Nonce"] = CRED_DPOP_NONCE
    return resp

if __name__ == "__main__":
    log(f"Mock DPC issuer on :{PORT}  base={BASE}  CIF URL={BASE}/cif")
    log(f"challenge={MOCK_CHALLENGE} token_nonce={MOCK_TOKEN_NONCE} cred_401={MOCK_CRED_NONCE_401} anon={MOCK_ANON}")
    app.run(host="0.0.0.0", port=PORT)
