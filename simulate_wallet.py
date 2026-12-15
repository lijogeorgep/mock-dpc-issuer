"""Plays the wallet against the mock, end to end, to prove the mock works (no phone needed)."""
import base64, hashlib, json, sys, time, uuid, requests
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
BASE = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8080"
b64u = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def unb64u(s): return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
key = ec.generate_private_key(ec.SECP256R1()); n = key.public_key().public_numbers()
JWK = {"kty": "EC", "crv": "P-256", "x": b64u(n.x.to_bytes(32, "big")), "y": b64u(n.y.to_bytes(32, "big"))}
def jwt(header, payload):
    si = b64u(json.dumps(header).encode()) + "." + b64u(json.dumps(payload).encode())
    r, s = decode_dss_signature(key.sign(si.encode(), ec.ECDSA(hashes.SHA256()))); return si + "." + b64u(r.to_bytes(32,"big")+s.to_bytes(32,"big"))
def dpop(htm, url, nonce=None, ath=None):
    p = {"jti": str(uuid.uuid4()), "htm": htm, "htu": url, "iat": int(time.time())}
    if nonce: p["nonce"] = nonce
    if ath: p["ath"] = ath
    return jwt({"typ": "dpop+jwt", "alg": "ES256", "jwk": JWK}, p)
ok = lambda c, m: print(("PASS " if c else "FAIL ") + m) or (c or sys.exit(1))

offer = requests.get(f"{BASE}/offer").json()                       # what the CIF returns to the wallet
code = offer["grants"]["urn:ietf:params:oauth:grant-type:pre-authorized_code"]["pre-authorized_code"]
ok(offer["credential_issuer"] == BASE, "offer carries the issuer")
im = requests.get(f"{BASE}/.well-known/openid-credential-issuer").json()
am = requests.get(f"{BASE}/.well-known/oauth-authorization-server").json()
ch = None
if am.get("challenge_endpoint"):
    ch = requests.post(am["challenge_endpoint"], headers={"Accept": "application/json"}).json()["attestation_challenge"]
    ok(bool(ch), "challenge endpoint returned attestation_challenge")
pop = jwt({"typ": "oauth-client-attestation-pop+jwt", "alg": "ES256"}, {"iss": "wallet", "aud": am["issuer"], "jti": "1", "iat": int(time.time()), **({"challenge": ch} if ch else {})})
form = {"grant_type": "urn:ietf:params:oauth:grant-type:pre-authorized_code", "pre-authorized_code": code}
hdr = {"OAuth-Client-Attestation": "x.y.z", "OAuth-Client-Attestation-PoP": pop}
r = requests.post(am["token_endpoint"], data=form, headers={**hdr, "DPoP": dpop("POST", am["token_endpoint"])})
if r.status_code == 400 and r.json().get("error") == "use_dpop_nonce":
    print("PASS token endpoint demanded a nonce (400 use_dpop_nonce); retrying with it")
    r = requests.post(am["token_endpoint"], data=form, headers={**hdr, "DPoP": dpop("POST", am["token_endpoint"], r.headers["DPoP-Nonce"])})
ok(r.status_code == 200, "token issued (DPoP-bound)")
at = r.json()["access_token"]; ath = b64u(hashlib.sha256(at.encode()).digest())
cn = requests.post(im["nonce_endpoint"]); ok(cn.status_code == 200, "nonce endpoint ok")
proof = jwt({"typ": "openid4vci-proof+jwt", "alg": "ES256", "jwk": JWK}, {"aud": im["credential_issuer"], "iat": int(time.time()), "nonce": cn.json()["c_nonce"]})
body = {"credential_configuration_id": "com.emvco.dpc_sdjwt", "proofs": {"jwt": [proof]}}
ce = im["credential_endpoint"]; H = lambda n: {"Authorization": f"DPoP {at}", "DPoP": dpop("POST", ce, n, ath)}
r = requests.post(ce, json=body, headers=H(r.headers.get("DPoP-Nonce")))
if r.status_code == 401 and 'use_dpop_nonce' in r.headers.get("WWW-Authenticate", ""):
    print("PASS credential endpoint answered 401 use_dpop_nonce (RFC 9449 s9); retrying with DPoP-Nonce")
    r = requests.post(ce, json=body, headers=H(r.headers["DPoP-Nonce"]))
ok(r.status_code == 200, "credential issued")
sd = r.json()["credentials"][0]["credential"]; jwt_part, *discs = sd.split("~")
hd, pl = (json.loads(unb64u(x)) for x in jwt_part.split(".")[:2])
ok(hd["typ"] == "dc+sd-jwt" and pl["vct"] == "com.emvco.payment_card", "SD-JWT of type com.emvco.payment_card")
ok(pl["cnf"]["jwk"] == JWK, "credential bound to the wallet's P-256 key")
print("claims:", [json.loads(unb64u(d))[1:] for d in discs if d])
reuse = requests.post(am["token_endpoint"], data=form, headers={**hdr, "DPoP": dpop("POST", am["token_endpoint"], 'x')})
ok(reuse.status_code == 400, "pre-authorised code cannot be reused")
print("ALL GOOD")
