#!/usr/bin/env python3
"""End-to-end test. Started by run.sh, which sets everything up."""
import contextlib, http.client, http.cookiejar, json, os, re, signal, socket, ssl, subprocess
import sys, threading, time, urllib.error, urllib.parse, urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
WORK = Path(os.environ["E2E_WORK"])
URL = "https://localhost:18443"
NS = "kube-system"
TLS = ssl.create_default_context(cafile=str(WORK / "ca.crt"))
SCIM_TOKEN = (WORK / "scim-token").read_text()
ADMIN = {**os.environ, "KUBECONFIG": str(WORK / "kubeconfig")}

sys.path.insert(0, str(HERE))
import idp  # noqa: E402

KEY = json.loads((WORK / "key.json").read_text())


# ------------------------------------------------------------------- helpers

def step(text):
    print(f"\n== {text}", flush=True)


def check(ok, what, detail=""):
    print(("  ok    " if ok else "  FAIL  ") + what, flush=True)
    if not ok:
        raise SystemExit(f"FAILED: {what}\n{detail}")


def equal(got, want, what):
    check(got == want, what, f"got  {got!r}\nwant {want!r}")


def until(f, what, timeout=10.0):
    """Wait for f() and report how long it took."""
    start = time.time()
    while True:
        got = f()
        took = time.time() - start
        if got:
            return check(True, f"{what} ({took:.1f}s)")
        if took > timeout:
            check(False, f"{what} (not within {timeout}s)")
        time.sleep(0.1)


def kubectl(*args, env=ADMIN, ok=True, data=None, timeout=120):
    p = subprocess.run(["kubectl", *args], env=env, input=data, capture_output=True, text=True,
                       timeout=timeout)
    if ok and p.returncode:
        raise SystemExit(f"kubectl {' '.join(args)}: {p.stderr}")
    return p


def call(port, method, path, body=None, **headers):
    """One HTTPS request to a local port; returns (status, body, headers)."""
    c = http.client.HTTPSConnection("localhost", port, context=TLS, timeout=15)
    headers = {k.replace("_", "-"): v for k, v in headers.items()}
    c.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers)
    r = c.getresponse()
    text = r.read().decode()
    c.close()
    with contextlib.suppress(ValueError):
        text = json.loads(text)
    return r.status, text, r.headers


def mail(who):
    return f"{who}@example.com"


def bearer(who, **kw):
    return "Bearer " + idp.id_token(KEY, mail(who), **kw)


class Pod:
    """One replica, reached directly through a port-forward."""

    def __init__(self, name):
        self.name = name
        self.proc = subprocess.Popen(
            ["kubectl", "-n", NS, "port-forward", f"pod/{name}", ":8443", ":8444"], env=ADMIN,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        ports = []
        while len(ports) < 2:
            line = self.proc.stdout.readline()
            if not line:
                raise SystemExit(f"port-forward to {name} failed")
            if m := re.match(r"Forwarding from 127.0.0.1:(\d+)", line):
                ports.append(int(m[1]))
        self.port, self.scim_port = ports
        threading.Thread(target=self.proc.stdout.read, daemon=True).start()

    def status(self, who, path="/api/v1/namespaces/default/configmaps", method="GET", body=None,
               cluster=None):
        h = {"Authorization": bearer(who), "Content_Type": "application/json"}
        prefix = f"/clusters/{cluster}" if cluster else ""
        return call(self.port, method, prefix + path, body, **h)[0]

    def can_edit(self, who, cluster=None):
        """A dry run needs the same permission as the real thing."""
        path = "/api/v1/namespaces/default/configmaps?dryRun=All"
        body = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "probe"}}
        return self.status(who, path, "POST", body, cluster) == 201

    def api(self, who, method, path, body=None):
        s, b, _ = call(self.port, method, "/kiny/v1/" + path, body, Authorization=bearer(who))
        return s, b

    def scim(self, method, path, body=None):
        s, b, _ = call(self.scim_port, method, "/scim/v2/" + path, body,
                       Authorization="Bearer " + SCIM_TOKEN, Content_Type="application/scim+json")
        if s >= 300:
            raise SystemExit(f"SCIM {method} {path}: {s} {b}")
        return b

    def log(self):
        """Audit events: the JSON lines among the pod's output."""
        text = kubectl("-n", NS, "logs", self.name, "-c", "proxy").stdout
        return [json.loads(l) for l in text.splitlines() if l.startswith("{")]

    def close(self):
        self.proc.kill()


def running():
    """Names of ready pods that aren't being deleted."""
    v = json.loads(kubectl("-n", NS, "get", "pods", "-l", "app=kiny", "-o", "json").stdout)
    ready = lambda p: any(c["type"] == "Ready" and c["status"] == "True"
                          for c in p["status"].get("conditions", []))
    return [p["metadata"]["name"] for p in v["items"]
            if ready(p) and "deletionTimestamp" not in p["metadata"]]


def pods():
    until(lambda: len(running()) == 2, "two replicas are ready", 120)
    return [Pod(n) for n in running()]


class Person:
    """Someone with their own kinyctl directory and kubeconfig."""

    def __init__(self, who):
        self.who = who
        home = WORK / "home" / who
        subprocess.run(["rm", "-rf", str(home)], check=True)
        home.mkdir(parents=True)
        self.home = home
        self.env = {**os.environ, "KINY_HOME": str(home / "kiny"), "E2E_USER": who,
                    "KUBECONFIG": str(home / "config"), "BROWSER": str(HERE / "browser.py")}

    def ctl(self, *args, ok=True, **env):
        p = subprocess.run([str(ROOT / "target/debug/kinyctl"), *args], env={**self.env, **env},
                           capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
        if ok and p.returncode:
            raise SystemExit(f"{self.who}: kinyctl {' '.join(args)}: {p.stderr}")
        return p

    def login(self, **env):
        return self.ctl("login", URL, "--ca", str(WORK / "ca.crt"), **env).stdout

    def kubectl(self, *args, **kw):
        return kubectl(*args, env=self.env, ok=False, **kw)


class Stream:
    """A long-running exec through one replica, to see when it is cut."""

    def __init__(self, pod, who, cluster="main"):
        cfg = WORK / f"stream-{who}-{cluster}.config"
        cfg.write_text(json.dumps({
            "apiVersion": "v1", "kind": "Config", "current-context": "c",
            "clusters": [{"name": "c", "cluster": {
                "server": f"https://localhost:{pod.port}/clusters/{cluster}",
                "certificate-authority": str(WORK / "ca.crt")}}],
            "users": [{"name": "u", "user": {"token": bearer(who)[7:]}}],
            "contexts": [{"name": "c", "context": {"cluster": "c", "user": "u"}}]}))
        self.proc = subprocess.Popen(
            ["kubectl", "-n", "default", "exec", "e2e-shell", "--", "sh", "-c",
             "echo started; while sleep 0.2; do echo tick; done"],
            env={**os.environ, "KUBECONFIG": str(cfg)}, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, text=True)
        check(self.proc.stdout.readline() == "started\n", f"{who} has an open exec session in {cluster}")
        self.last = time.time()
        threading.Thread(target=self.drain, daemon=True).start()

    def drain(self):
        for _ in self.proc.stdout:
            self.last = time.time()

    def alive(self):
        return self.proc.poll() is None

    def close(self):
        self.proc.kill()


class Browser:
    """Cookies and redirects, like the dashboard's page."""

    def __init__(self):
        self.jar = http.cookiejar.CookieJar()
        self.open = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=TLS),
            urllib.request.HTTPCookieProcessor(self.jar)).open

    def login(self, who):
        """Returns the address the login ends at."""
        page = self.open(URL + "/kiny/auth/login", timeout=15)
        check("Test IdP" in page.read().decode(), f"{who} is sent to the IdP")
        return self.open(f"{page.url}&user={mail(who)}", timeout=15).url

    def cookie(self):
        return "; ".join(f"{c.name}={c.value}" for c in self.jar)


# --------------------------------------------------------------------- tests

def provision(a):
    step("the IdP provisions users and groups over SCIM")
    for kind in ("Groups", "Users"):
        while found := a.scim("GET", kind)["Resources"]:
            for r in found:
                call(a.scim_port, "DELETE", f"/scim/v2/{kind}/{r['id']}",
                     Authorization="Bearer " + SCIM_TOKEN)
    ids = {w: a.scim("POST", "Users", {"userName": mail(w), "active": True})["id"]
           for w in idp.PEOPLE if w != "eve"}
    groups = {"developers": "ann dan", "sre": "sam sue", "security": "aud",
              "platform-admins": "max", "kiny:cluster-admin": "bob"}
    gids = {g: a.scim("POST", "Groups", {
        "displayName": g, "members": [{"value": ids[m]} for m in who.split()]})["id"]
        for g, who in groups.items()}
    equal(len(a.scim("GET", "Users")["Resources"]), 7, "seven users exist")
    return ids, gids


def dashboard(a, b):
    step("dashboard login, sessions and headers")
    br = Browser()
    equal(br.login("ann"), URL + "/kiny/", "ann ends up in the dashboard")
    for c in br.jar:
        check(c.name.startswith("__Host-") and c.secure and c.path == "/" and not c.domain_specified
              and c.has_nonstandard_attr("HttpOnly"),
              f"cookie {c.name} is Secure, HttpOnly and this host's own")
    ck = br.cookie()
    for p in (a, b):
        s, v, _ = call(p.port, "GET", "/kiny/v1/me", Cookie=ck)
        equal((s, v.get("user")), (200, mail("ann")), f"the session works on {p.name}")
    main, edge = v["clusters"]
    equal((main["open"], main["kubernetes_groups"]), (True, ["developers", "kiny:view"]),
          "ann has her default access")
    equal((edge["name"], edge["open"]), ("edge", False), "and sees a cluster she could ask for")
    equal((v["approver"], v["reader"]), (False, False), "ann is no approver and no reader")
    s = call(a.port, "GET", "/api/v1/namespaces", Cookie=ck)[0]
    equal(s, 401, "the Kubernetes proxy does not accept the cookie")
    body = {"role": "edit", "duration": "1h", "reason": "csrf"}
    equal(call(a.port, "POST", "/kiny/v1/requests", body, Cookie=ck)[0], 403,
          "a write without the custom header is refused")
    s = call(a.port, "POST", "/kiny/v1/requests", body, Cookie=ck, X_Kiny_Request="1",
             Origin="https://evil.example")[0]
    equal(s, 403, "a write from another origin is refused")
    equal(call(a.port, "GET", "/kiny/v1/me", Cookie=ck[:-2])[0], 401, "a changed cookie is refused")
    equal(call(a.port, "GET", "/kiny/v1/me", Cookie=f"{ck}; {ck}")[0], 401, "and so are two of them")
    for path in ("admin/users", "admin/groups", "admin/audit", "admin/status"):
        equal(a.api("ann", "GET", path)[0], 403, f"ann may not read {path}")
        equal(a.api("aud", "GET", path)[0], 200, f"an auditor may read {path}")
    _, _, h = call(a.port, "GET", "/kiny/")
    check("default-src 'none'" in h["Content-Security-Policy"] and h["X-Frame-Options"] == "DENY",
          "the page has a strict CSP and can't be framed")
    equal(Browser().login("eve"), URL + "/kiny/?error=unknown", "an unprovisioned user gets no session")
    s, _, h = call(a.port, "GET", "/kiny/auth/callback?code=x&state=y")
    equal((s, h["Location"]), (303, "/kiny/?error=expired"), "a callback nobody asked for is refused")


def command_line():
    step("kinyctl sets up kubectl")
    ann, sam, top = Person("ann"), Person("sam"), Person("max")
    for p in (ann, sam, top):
        check(f"Logged in as {mail(p.who)}" in p.login(), f"{p.who} logs in")
    equal(oct((ann.home / "kiny/token.json").stat().st_mode)[-3:], "600", "the token file is private")
    equal(oct((ann.home / "kiny").stat().st_mode)[-3:], "700", "so is its directory")
    equal(ann.kubectl("config", "current-context").stdout.strip(), "kiny-main", "the context is set")
    p = ann.kubectl("get", "pods", "-A")
    check(p.returncode == 0 and "e2e-shell" in p.stdout, "ann can list pods with plain kubectl", p.stderr)
    p = ann.kubectl("create", "configmap", "nope")
    check(p.returncode and "forbidden" in p.stderr, "but not change anything", p.stderr)
    check("kinyctl request edit --cluster main" in p.stderr, "and kubectl says how to get there", p.stderr)
    p = ann.ctl("token", "--server=https://other.example", ok=False)
    check(p.returncode and "belongs to" in p.stderr and not p.stdout, "a context of another server gets no token")
    eve = Person("eve")
    p = eve.ctl("login", URL, "--ca", str(WORK / "ca.crt"), ok=False)
    check(p.returncode and "not provisioned" in p.stderr, "eve is told she isn't provisioned", p.stderr)

    step("renewing logins")
    # Good for 65 s, so renewed (a minute before its end) after five.
    ann.login(E2E_TTL="65")
    time.sleep(6)
    before = json.loads((ann.home / "kiny/token.json").read_text())
    procs = [subprocess.Popen([str(ROOT / "target/debug/kinyctl"), "token"], env=ann.env,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True)
             for _ in range(8)]
    tokens = {json.loads(p.communicate(timeout=30)[0])["status"]["token"] for p in procs}
    equal(len(tokens), 1, "eight kubectls at once cause one renewal")
    after = json.loads((ann.home / "kiny/token.json").read_text())
    check(after["refresh_token"] != before["refresh_token"], "the rotated refresh token is kept")
    time.sleep(6)
    equal(ann.ctl("token", ok=False).returncode, 0, "and works the next time")
    ann.ctl("logout")
    p = ann.ctl("token", ok=False)
    check(p.returncode and "kinyctl login" in p.stderr, "after logout kubectl is told what to do")
    ann.login()
    return ann, sam, top


def approval(a, b, ann, sam):
    step("request and approval")
    check(not a.can_edit("ann"), "ann can't edit yet")
    text = ann.ctl("request", "edit", "--for", "1h", "--reason", "배포 장애 확인").stdout
    rid = text.split()[0]
    check("pending" in text, "ann's request waits for a decision", text)
    p = ann.ctl("approve", rid, ok=False)
    check(p.returncode and "your own request" in p.stderr, "ann can't approve it herself", p.stderr)
    check(not a.can_edit("ann"), "asking alone gives nothing")
    p = ann.ctl("request", "cluster-admin", "--reason", "x", ok=False)
    check(p.returncode and "may not request" in p.stderr, "a role for others can't be requested")
    equal(a.api("max", "POST", f"requests/{full(a, rid)}/approve", {})[0], 403, "an admin can't approve")
    check("배포 장애 확인" in sam.ctl("requests").stdout, "sam sees it with the reason")
    sam.ctl("approve", rid, "--comment", "확인했습니다")
    for p in (a, b):
        until(lambda: p.can_edit("ann"), f"ann can edit through {p.name}")
    for secret in ("kiny-session-key", "kiny-clusters"):
        equal(a.status("ann", f"/api/v1/namespaces/{NS}/secrets/{secret}"), 403,
              f"but not read {secret}")
    check("Temporary:" in ann.ctl("me").stdout, "kinyctl me shows the grant")
    s, v = b.api("sue", "POST", f"requests/{full(a, rid)}/approve", {})
    equal(s, 409, "it can't be approved twice")
    return full(a, rid)


def full(pod, prefix):
    v = pod.api("aud", "GET", "requests")[1]["requests"]
    return next(r["id"] for r in v if r["id"].startswith(prefix))


def revocation(a, b, rid, ids, top):
    step("revocation reaches the other replica and open sessions")
    # The test user needs edit for exec; view isn't enough.
    s = Stream(a, "ann")
    equal(b.api("max", "POST", f"requests/{rid}/revoke", {"comment": "done"})[0], 200,
          "an admin revokes the grant on the other replica")
    until(lambda: not s.alive(), "the exec session is cut")
    until(lambda: not a.can_edit("ann") and not b.can_edit("ann"), "ann can't edit anywhere")
    equal(a.status("ann"), 200, "ann keeps her default access")

    step("leaving the company ends everything")
    _, r = a.api("ann", "POST", "requests", {"role": "edit", "clusters": ["main"], "duration": "1h",
                                              "reason": "again"})
    equal(b.api("sam", "POST", f"requests/{r['id']}/approve", {})[0], 200, "ann has a new grant")
    until(lambda: a.can_edit("ann"), "it works")
    s = Stream(a, "ann")
    br = Browser()
    br.login("ann")
    off = {"Operations": [{"op": "replace", "path": "active", "value": False}]}
    b.scim("PATCH", f"Users/{ids['ann']}", off)
    until(lambda: not s.alive(), "the exec session is cut")
    until(lambda: a.status("ann") == b.status("ann") == 403, "both replicas refuse ann")
    equal(call(a.port, "GET", "/kiny/v1/me", Cookie=br.cookie())[0], 403, "so does the dashboard session")
    off["Operations"][0]["value"] = True
    b.scim("PATCH", f"Users/{ids['ann']}", off)
    until(lambda: a.status("ann") == 200, "ann comes back")
    check(not a.can_edit("ann") and not b.can_edit("ann"), "without the old grant")
    return r["id"]


def expiry(a, b, sam):
    step("grants end on time")
    _, r = a.api("ann", "POST", "requests", {"role": "edit", "clusters": ["main"], "duration": "60s",
                                              "reason": "short"})
    s, r = b.api("sam", "POST", f"requests/{r['id']}/approve", {})
    equal(s, 200, "a one-minute grant")
    until(lambda: a.can_edit("ann") and b.can_edit("ann"), "ann can edit")
    s = Stream(b, "ann")
    time.sleep(max(0, r["expires_at"] - time.time() - 3))
    check(s.alive() and a.can_edit("ann"), "still works three seconds before the end")
    until(lambda: not s.alive(), "the exec session is cut")
    late = time.time() - r["expires_at"]
    check(-1.5 < late < 2.5, f"{late:+.1f}s from the agreed end")
    time.sleep(1)
    check(not a.can_edit("ann") and not b.can_edit("ann"), "no replica lets ann edit")
    return r["id"]


def impostor(a):
    step("a SCIM group can't pose as a policy group")
    v = a.api("bob", "GET", "me")[1]
    equal((v["groups"], v["clusters"][0]["kubernetes_groups"]), (["kiny:cluster-admin"], []),
          "bob's group of that name gives nothing")
    equal(a.status("bob", "/api/v1/nodes"), 403, "and bob can't list nodes")


def audit_log(a, b, rids):
    step("audit log")
    a.status("eve", "/api/v1/secrets")
    h = call(a.port, "GET", "/api/v1/pods?limit=1", Authorization=bearer("ann"), Audit_ID="forged")[2]
    time.sleep(1)
    logs = a.log() + b.log()
    for rid in rids:
        seen = sorted(e["status"] for e in logs if e["event"] == "access" and e["id"] == rid)
        check(seen[0] == "approved" and "pending" in seen and len(seen) == len(set(seen)),
              f"each change of {rid[:8]} is logged once: {', '.join(seen)}")
    ex = [e for e in logs if e["event"] == "api" and e["path"].endswith("/exec")]
    check(ex and all(e["user"] == mail("ann") and e.get("grants") and e.get("audit_id") for e in ex),
          "exec is logged with user, grant and audit id")
    check(any(e.get("audit_id") == h["Audit-Id"] for e in logs) and h["Audit-Id"] != "forged",
          "the apiserver uses the same audit id, and a client can't choose it")
    check("tick" not in json.dumps(logs), "but not the command line")
    ends = [e["reason"] for e in logs if e["event"] == "stream_end"]
    equal(ends.count("revoked"), 3, "the three cut sessions are logged as revoked")
    check(any(e["event"] == "denied" and e["user"] == mail("eve") for e in logs), "refused users are logged")
    check(any(e["event"] == "login" and e["user"] == mail("ann") for e in logs), "dashboard logins are logged")
    check(any(e["event"] == "scim" and e["method"] == "PATCH" for e in logs), "SCIM changes are logged")


def other_clusters(a, b, ann, sam):
    step("a second cluster")
    equal(a.status("sam", cluster="edge"), 200, "sam reaches it through kiny")
    equal(a.status("ann", cluster="edge"), 403, "ann is not let in")
    equal(a.status("sam", cluster="nope"), 403, "nor is sam into one that doesn't exist")
    equal(a.status("sam", "/api/v1/nodes", cluster="edge"), 403, "its own RBAC applies")

    step("giving a role on the spot")
    version = a.api("ann", "GET", "me")[1]["version"]
    got = []
    waiter = threading.Thread(target=lambda: got.append(
        (b.api("ann", "GET", f"wait?v={version}")[1], time.time())))
    waiter.start()
    time.sleep(1)
    check(not got, "ann's dashboard waits for news")
    p = ann.ctl("give", mail("dan"), "edit", "--cluster", "all", "--reason", "x", ok=False)
    check(p.returncode != 0, "ann is no approver and can't give anything", p.stdout)
    p = sam.ctl("give", mail("sam"), "edit", "--cluster", "all", "--reason", "x", ok=False)
    check(p.returncode != 0, "sam can't give a role to himself", p.stdout)
    start = time.time()
    sam.ctl("give", mail("ann"), "edit", "--cluster", "all", "--for", "1h", "--reason", "incident 42")
    waiter.join()
    check(got[0][0]["changed"] and got[0][1] - start < 3, "the dashboard hears of it at once", str(got))
    for p in (a, b):
        until(lambda: p.can_edit("ann", "edge") and p.can_edit("ann"), f"ann can edit both through {p.name}")
    ann.ctl("kubeconfig")
    p = ann.kubectl("--context", "kiny-edge", "get", "pods", "-A")
    check("kiny-e2e-member" in p.stdout, "with plain kubectl, too", p.stderr)

    step("handing over")
    both = next(g for g in a.api("ann", "GET", "me")[1]["grants"])
    s1, s2 = Stream(a, "ann", "main"), Stream(b, "ann", "edge")
    equal(a.api("aud", "POST", f"requests/{both['id']}/handover", {"user": mail("dan")})[0], 404,
          "nobody else can hand ann's grant over")
    ann.ctl("handover", both["id"][:8], mail("aud"))
    until(lambda: not s1.alive() and not s2.alive(), "ann's sessions are cut in both clusters")
    until(lambda: a.can_edit("aud", "edge") and b.can_edit("aud"), "her colleague can edit")
    check(not a.can_edit("ann") and not b.can_edit("ann", "edge"), "ann no longer can")
    new = a.api("aud", "GET", "me")[1]["grants"][0]
    equal(new["expires_at"], both["expires_at"], "the end stays the same")

    step("one cluster at a time")
    grant = {}
    for c in ("main", "edge"):
        st, r = a.api("sam", "POST", "grants", {"user": mail("ann"), "role": "edit", "clusters": [c],
                                                "duration": "1h", "reason": c})
        equal(st, 200, f"ann gets {c} alone")
        grant[c] = r["id"]
    until(lambda: a.can_edit("ann", "edge") and a.can_edit("ann"), "both work")
    s1, s2 = Stream(a, "ann", "main"), Stream(a, "ann", "edge")
    equal(b.api("max", "POST", f"requests/{grant['edge']}/revoke", {})[0], 200, "edge is revoked")
    until(lambda: not s2.alive(), "the session there is cut")
    until(lambda: a.status("ann", cluster="edge") == 403, "ann is out of that cluster")
    time.sleep(1)
    check(s1.alive() and a.can_edit("ann"), "the other one isn't affected")
    s1.close()

    step("chat notifications")
    logs = "".join(kubectl("-n", NS, "logs", p.name, "-c", "idp").stdout for p in (a, b))
    said = [json.loads(l)["text"] for l in logs.splitlines() if l.startswith('{"text"')]
    check(any("incident 42" in x and "/kiny/#request/" in x for x in said), "the channel is told", str(said))
    equal(len([x for x in said if x.endswith(grant["edge"])]), 2, "once per change, not per replica")


def cluster_down(a):
    step("a cluster that hangs")
    node = "kiny-e2e-member-control-plane"
    subprocess.run(["docker", "pause", node], check=True, capture_output=True)
    try:
        def stuck():
            with contextlib.suppress(OSError):
                a.status("sam", cluster="edge")
        threads = [threading.Thread(target=stuck) for _ in range(10)]
        for t in threads:
            t.start()
        start = time.time()
        got = {a.status("sam") for _ in range(20)}
        check(got == {200} and time.time() - start < 5, "the other one works as before", str(got))
        st, v = a.api("aud", "GET", "admin/status")
        equal([c["ok"] for c in v["clusters"]], [True, False], "the status page shows it")
    finally:
        subprocess.run(["docker", "unpause", node], check=True, capture_output=True)
    until(lambda: a.status("sam", cluster="edge") == 200, "it comes back by itself", 60)


class Traffic:
    """Steady requests through the Service; counts what fails."""

    def __init__(self):
        self.ok, self.bad, self.stop = 0, [], False
        self.threads = [threading.Thread(target=self.run) for _ in range(4)]
        for t in self.threads:
            t.start()

    def run(self):
        auth = bearer("ann")
        while not self.stop:
            try:
                s = call(18443, "GET", "/api/v1/namespaces/default/configmaps", Authorization=auth)[0]
                self.ok, _ = (self.ok + 1, 0) if s == 200 else (self.ok, self.bad.append(s))
            except (OSError, http.client.HTTPException) as e:
                self.bad.append(repr(e))
            time.sleep(0.05)

    def end(self):
        self.stop = True
        for t in self.threads:
            t.join()


def availability():
    step("updates and pod loss")
    t = Traffic()
    kubectl("-n", NS, "rollout", "restart", "deployment/kiny")
    kubectl("-n", NS, "rollout", "status", "deployment/kiny", "--timeout=180s", timeout=200)
    until(lambda: len(running()) == 2, "rolling update is done", 60)
    time.sleep(12)
    t.end()
    check(not t.bad, f"no request of {t.ok} failed during a rolling update", str(t.bad[:5]))

    t = Traffic()
    time.sleep(1)
    kubectl("-n", NS, "delete", "pod", running()[0], "--grace-period=0", "--force")
    until(lambda: len(running()) == 2, "a killed pod is replaced", 90)
    n = len(t.bad)
    time.sleep(5)
    t.end()
    print(f"        {t.ok} requests succeeded, {n} failed while the pod was lost")
    equal(len(t.bad), n, "and none fail afterwards")


def state_survives(a):
    step("applying the manifests again")
    n = len(a.scim("GET", "Users")["Resources"])
    kubectl("apply", "-k", str(HERE / "overlay"))
    time.sleep(2)
    equal(len(a.scim("GET", "Users")["Resources"]), n, "keeps the state")


def bad_policy():
    step("a policy with a mistake")
    until(lambda: len(running()) == 2, "two replicas are ready", 120)
    good = running()
    text = kubectl("kustomize", str(HERE / "overlay")).stdout
    bad, n = re.subn(r'"max_duration": "8h"', '"max_durration": "8h"', text)
    check(n == 1, "break the policy")
    # A name of its own, as kustomize would give it.
    bad = re.sub(r"kiny-policy-\w+", "kiny-policy-broken", bad)
    kubectl("apply", "-f", "-", data=bad)
    new = lambda: kubectl("-n", NS, "get", "pods", "-l", "app=kiny", "-o", "json").stdout
    until(lambda: any(
        c.get("lastState", {}).get("terminated") or c["state"].get("terminated")
        for p in json.loads(new())["items"] if p["metadata"]["name"] not in good
        for c in p["status"].get("containerStatuses", []) if c["name"] == "proxy"),
        "the new pod refuses to start", 60)
    equal(sorted(running()), sorted(good), "the old pods keep serving")
    equal(call(18443, "GET", "/api/v1/namespaces", Authorization=bearer("ann"))[0], 200, "ann notices nothing")
    kubectl("apply", "-k", str(HERE / "overlay"))
    kubectl("-n", NS, "delete", "configmap", "kiny-policy-broken")
    kubectl("-n", NS, "rollout", "status", "deployment/kiny", "--timeout=120s", timeout=130)


def fail_closed(a, b):
    step("state that can't be read")
    good = json.loads(kubectl("-n", NS, "get", "secret", "kiny-state", "-o", "json").stdout)["data"]
    s = Stream(a, "sam")
    patch = lambda d: kubectl("-n", NS, "patch", "secret", "kiny-state", "--type=merge", "-p",
                              json.dumps({"data": d}))
    patch({"access.json": "e30K"})  # `{}`: no list of requests
    until(lambda: a.status("sam") == b.status("sam") == 503, "both replicas stop serving")
    until(lambda: not s.alive(), "open sessions are cut")
    patch(good)
    until(lambda: a.status("sam") == b.status("sam") == 200, "repairing it brings them back", 45)

    step("state that can't be followed")
    # Proxying would still work: only the Secret is out of reach.
    s = Stream(a, "sam")
    role = kubectl("-n", NS, "get", "rolebinding", "kiny-state-access", "-o", "json").stdout
    kubectl("-n", NS, "delete", "rolebinding", "kiny-state-access")
    equal(a.status("sam"), 200, "a short outage goes unnoticed")
    until(lambda: a.status("sam") == 503, "after the limit the replica stops serving", 180)
    until(lambda: not s.alive(), "and cuts open sessions")
    v = json.loads(role)
    v["metadata"] = {k: v["metadata"][k] for k in ("name", "namespace")}
    kubectl("apply", "-f", "-", data=json.dumps(v))
    until(lambda: a.status("sam") == b.status("sam") == 200, "it recovers by itself", 90)


def main():
    start = time.time()
    a, b = pods()
    ids, _ = provision(a)
    until(lambda: b.status("ann") == 200, "the other replica knows them too")
    dashboard(a, b)
    ann, sam, top = command_line()
    first = approval(a, b, ann, sam)
    second = revocation(a, b, first, ids, top)
    third = expiry(a, b, sam)
    impostor(a)
    audit_log(a, b, [first, second, third])
    other_clusters(a, b, ann, sam)
    cluster_down(a)
    state_survives(a)
    fail_closed(a, b)
    a.close(), b.close()
    bad_policy()
    availability()
    print(f"\nAll passed in {time.time() - start:.0f}s")


if __name__ == "__main__":
    main()
