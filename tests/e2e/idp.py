"""A stand-in identity provider for the end-to-end test. Standard library only.

Never use it for anything else: whoever opens the login page picks a user.

`python idp.py keygen` prints a signing key; `python idp.py KEYFILE` serves.
Login codes carry their own data, so every copy of the server accepts them
(one runs next to each kiny pod, because the issuer is a localhost address).
Refresh tokens rotate, and using one twice ends that login, as strict IdPs do.
"""
import base64, hashlib, html, json, secrets, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock
from urllib.parse import parse_qs, urlencode, urlsplit

ISSUER = "http://localhost:19000"
PEOPLE = ["ann", "dan", "sam", "sue", "aud", "max", "bob", "eve"]


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def number(n):
    return b64(n.to_bytes((n.bit_length() + 7) // 8, "big"))


def prime(bits):
    while True:
        n = secrets.randbits(bits) | (3 << (bits - 2)) | 1
        if n % 65537 == 1 or any(n % p == 0 for p in (3, 5, 7, 11, 13, 17, 19, 23, 29, 31)):
            continue
        d, r = n - 1, 0
        while d % 2 == 0:
            d, r = d // 2, r + 1
        for _ in range(24):
            x = pow(secrets.randbelow(n - 3) + 2, d, n)
            if x in (1, n - 1):
                continue
            for _ in range(r - 1):
                x = x * x % n
                if x == n - 1:
                    break
            else:
                break
        else:
            return n


def keygen():
    p, q = prime(1024), prime(1024)
    return {"n": p * q, "d": pow(65537, -1, (p - 1) * (q - 1))}


def sign(key, text):
    info = bytes.fromhex("3031300d060960864801650304020105000420")
    tail = info + hashlib.sha256(text.encode()).digest()
    padded = b"\x00\x01" + b"\xff" * (253 - len(tail)) + b"\x00" + tail
    return b64(pow(int.from_bytes(padded, "big"), key["d"], key["n"]).to_bytes(256, "big"))


def id_token(key, user, ttl=3600, nonce=None, **extra):
    now = int(time.time())
    claims = {"iss": ISSUER, "aud": "kubernetes", "sub": user, "email": user,
              "email_verified": True, "iat": now, "exp": now + ttl, **extra}
    if nonce:
        claims["nonce"] = nonce
    head = {"alg": "RS256", "typ": "JWT", "kid": "k1"}
    text = ".".join(b64(json.dumps(p).encode()) for p in (head, claims))
    return text + "." + sign(key, text)


class Idp(BaseHTTPRequestHandler):
    key, live, used, lock = None, {}, set(), Lock()

    def log_message(self, *a):
        pass

    def reply(self, body, status=200, kind="application/json", **headers):
        data = (body if isinstance(body, str) else json.dumps(body)).encode()
        self.send_response(status)
        for k, v in {"Content-Type": kind, "Content-Length": str(len(data)), **headers}.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        if url.path == "/.well-known/openid-configuration":
            return self.reply({"issuer": ISSUER, "jwks_uri": ISSUER + "/jwks",
                               "authorization_endpoint": ISSUER + "/authorize",
                               "token_endpoint": ISSUER + "/token"})
        if url.path == "/jwks":
            return self.reply({"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "k1",
                                         "n": number(self.key["n"]), "e": "AQAB"}]})
        if url.path != "/authorize":
            return self.reply({"error": "not_found"}, 404)
        if q.get("code_challenge_method") != "S256" or q.get("client_id") != "kubernetes":
            return self.reply({"error": "invalid_request"}, 400)
        if "user" not in q:
            links = "".join(
                f'<p><a href="/authorize?{html.escape(url.query)}&amp;user={p}@example.com">{p}</a></p>'
                for p in PEOPLE)
            return self.reply("<h1>Test IdP: log in as</h1>" + links, kind="text/html")
        code = b64(json.dumps({k: q.get(k) for k in (
            "user", "nonce", "code_challenge", "redirect_uri", "ttl")}).encode())
        back = urlencode({"code": code, "state": q.get("state", "")})
        self.reply("", 302, Location=q["redirect_uri"] + "?" + back)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        if self.path == "/hook":
            print(body, flush=True)  # the test reads the container's log
            return self.reply("ok")
        q = {k: v[0] for k, v in parse_qs(body).items()}
        if q.get("grant_type") == "authorization_code":
            c = json.loads(unb64(q["code"]))
            proof = b64(hashlib.sha256(q.get("code_verifier", "").encode()).digest())
            if proof != c["code_challenge"] or q.get("redirect_uri") != c["redirect_uri"]:
                return self.reply({"error": "invalid_grant"}, 400)
            login = {"user": c["user"], "ttl": int(c["ttl"] or 3600), "family": secrets.token_hex(8)}
            nonce = c["nonce"]
        else:
            with self.lock:
                old = q.get("refresh_token")
                login, nonce = self.live.pop(old, None), None
                if login is None:
                    # Reuse: the whole login ends.
                    family = next((f for t, f in self.used if t == old), None)
                    for t in [t for t, l in self.live.items() if l["family"] == family]:
                        del self.live[t]
                    return self.reply({"error": "invalid_grant"}, 400)
                self.used.add((old, login["family"]))
        new = secrets.token_hex(16)
        with self.lock:
            self.live[new] = login
        self.reply({"token_type": "Bearer", "refresh_token": new,
                    "id_token": id_token(self.key, login["user"], login["ttl"], nonce)})


if __name__ == "__main__":
    if sys.argv[1] == "keygen":
        print(json.dumps(keygen()))
    else:
        Idp.key = json.load(open(sys.argv[1]))
        ThreadingHTTPServer(("0.0.0.0", 19000), Idp).serve_forever()
