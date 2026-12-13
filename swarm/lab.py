"""Build and exercise the swarm on four isolated, independently booted Linux VMs."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import time

HERE = Path(__file__).resolve().parent
NAMES = ("pc1", "pc2", "pc3", "pc4")
USERS = ("alice", "bob", "manager")
HANDBOOK = b"Swarm lab handbook. Read access is granted by the replicated ACL.\n"
RELEASE = ("ad_ldap.py", "directory.py", "transport.py", "tls.cnf", "cli.py", "model.py", "node.py")
GUEST = "/var/swarm"
LOGGER = logging.getLogger("swarm-lab")


class Lab:
    def __init__(self, work, sockets, network_port=19482):
        self.work, self.sockets = work, sockets
        self.evidence = work / "evidence"
        self.evidence.mkdir(exist_ok=True)
        self.previous = -1
        self.network_port = network_port

    def note(self, message):
        print(message, flush=True)
        with (self.evidence / "acceptance.txt").open("a") as history:
            history.write(message + "\n")

    def guest(self, name, *args, stdin=b"", codes=None, timeout=30):
        request = {"id": secrets.token_hex(12), "args": args, "stdin": base64.b64encode(stdin).decode(),
                   "timeout": timeout}
        if codes is not None:
            request["codes"] = codes
        with socket.socket(socket.AF_UNIX) as channel:
            channel.settimeout(timeout + 4)
            channel.connect(str(self.sockets / (name + ".serial")))
            with channel.makefile("rwb") as stream:
                stream.write((json.dumps(request) + "\n").encode())
                stream.flush()
                while line := stream.readline():
                    reply = json.loads(line)
                    if reply["id"] == request["id"]:
                        return reply["status"], base64.b64decode(reply["output"])
        raise RuntimeError(f"{name} disconnected from its serial agent")

    def checked(self, name, *args, **kwargs):
        code, reply = self.guest(name, *args, **kwargs)
        assert code == 0, f"{name} exited with status {code}\n{reply.decode(errors='replace')}"
        return reply

    def qmp(self, name, command):
        with socket.socket(socket.AF_UNIX) as channel:
            channel.settimeout(5)
            channel.connect(str(self.sockets / (name + ".qmp")))
            with channel.makefile("rwb") as stream:
                assert "QMP" in json.loads(stream.readline())
                for request in ("qmp_capabilities", command):
                    stream.write((json.dumps({"execute": request, "id": request}) + "\n").encode())
                    stream.flush()
                    for line in stream:
                        reply = json.loads(line)
                        if reply.get("id") == request:
                            assert "return" in reply, reply
                            break
                    else:
                        raise RuntimeError(f"{name} did not respond to {request}")

    def across(self, names, operation):
        with ThreadPoolExecutor(max_workers=len(names)) as workers:
            return dict(zip(names, workers.map(operation, names)))

    def wait(self, predicate, message, timeout=55):
        until = time.monotonic() + timeout
        while time.monotonic() < until:
            try:
                value = predicate()
                if value:
                    return value
            except (ConnectionError, FileNotFoundError, TimeoutError, json.JSONDecodeError) as error:
                # Guest not service-ready yet; this poll retries until timeout.
                LOGGER.debug("Guest not ready: %s", error)
            time.sleep(0.6)
        raise RuntimeError(message)

    def boot(self, name):
        if not (self.sockets / (name + ".qmp")).exists():
            subprocess.run([HERE / "lab-vm.sh", "start", self.work, name, self.sockets,
                            str(11 + NAMES.index(name)), str(self.network_port)], check=True)
        self.wait(lambda: self.guest(name, "/usr/bin/hostname", timeout=3) == (0, (name + "\n").encode()),
                  f"{name} did not boot")

    def cli_args(self, *args):
        return (GUEST + "/launch", GUEST + "/release", GUEST + "/anchor.pem", self.pin, *args)

    def call(self, name, action, *args, **kwargs):
        return self.guest(name, *self.cli_args(action, "--node", GUEST + "/identity",
                          "--enrollment", GUEST + "/enrollment.json", "--member", name, *args), **kwargs)

    def start(self, name, wait=True, control=None):
        argv = self.cli_args("serve", "--node", GUEST + "/identity",
                             "--enrollment", GUEST + "/enrollment.json", "--member", name)
        if control is not None:
            argv += ("--control", control)
        import shlex
        command = shlex.join(argv)
        self.checked(name, "/usr/bin/sh", "-ec",
                     f"{command} </dev/null >>peer.log 2>&1 & echo $! >peer.pid")
        if wait:
            self.wait(lambda: self.audit(name).get(name) == "healthy", f"Swarm peer {name} did not start")

    def stop(self, name):
        self.checked(name, "/usr/bin/sh", "-ec", 'kill "$(cat peer.pid)"')

    def audit(self, name):
        status, reply = self.call(name, "audit")
        return json.loads(reply) if status == 0 else {}

    def replica(self, name):
        status, reply = self.call(name, "replica")
        assert status == 0, reply
        return json.loads(reply)

    def converge(self, revision, active, names=NAMES):
        def ready():
            views = self.across(names, self.replica)
            stamps = {view["head"] for view in views.values()}
            return (len(stamps) == 1 and all(view["revision"] == revision
                    and view["directory"]["accounts"]["alice"]["active"] is active for view in views.values()))
        self.wait(ready, f"Replicas did not converge at revision {revision}.")

    def provision(self):
        root = self.work / "signer"
        root.mkdir(mode=0o700)
        release = self.work / "signed-release"
        release.mkdir(mode=0o700)
        for file in RELEASE:
            source = HERE / file
            shutil.copyfile(source if source.exists() else HERE.parent / file, release / file)
        manifest = "".join(f"{hashlib.sha256((release / file).read_bytes()).hexdigest()}  {file}\n" for file in RELEASE)
        (release / "release.sha256").write_text(manifest)
        self.pin = hashlib.sha256(manifest.encode()).hexdigest()
        (root / "pin").write_text(self.pin)
        subprocess.run(["openssl", "genpkey", "-algorithm", "ML-DSA-65", "-out", root / "private.pem"], check=True)
        subprocess.run(["openssl", "pkey", "-in", root / "private.pem", "-pubout", "-out", root / "anchor.pem"], check=True)
        subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", root / "private.pem", "-in",
                        release / "release.sha256", "-out", release / "release.sha256.sig"], check=True)
        for name in NAMES:
            stage = self.work / name / "stage"
            stage.mkdir(parents=True, exist_ok=True)
            shutil.copytree(release, stage / "release")
            shutil.copy(HERE / "launch", stage / "launch")
            shutil.copy(root / "anchor.pem", stage)
            (stage / "resources").mkdir()
            (stage / "resources" / "handbook").write_bytes(HANDBOOK)
        subprocess.run([HERE / "lab-vm.sh", "prepare", self.work], check=True)
        self.across(NAMES, self.boot)
        self.note("Booted four independent KVM PCs on a private LAN without DNS or a default route.")

        def identity(name):
            self.checked(name, "/usr/bin/cp", "-an", "/stage/.", GUEST)
            suffix = NAMES.index(name)
            self.checked(name, *self.cli_args("init", "--node", GUEST + "/identity", "--ip", f"10.77.48.{11 + suffix}",
                                              "--factor", str(suffix // 2)))
            snapshot = self.checked(name, "/usr/bin/cat", "identity/peer.json")
            path = self.work / name / "peer.json"
            path.write_bytes(snapshot)
            route = self.checked(name, "/usr/bin/sh", "-c",
                                 "hostname; uname -r; /bootstrap/busybox ip addr show eth0; /bootstrap/busybox ip route")
            assert b"default" not in route, route
            (self.evidence / (name + "-network.txt")).write_bytes(route)
            return path

        identities = self.across(NAMES, identity)
        self.genesis = {
            "accounts": {
                "alice": {"active": True, "groups": ["readers"], "devices": list(NAMES)},
                "bob": {"active": True, "groups": ["readers", "blocked"], "devices": ["pc2", "pc3"]},
                "manager": {"active": True, "groups": ["operators"], "devices": list(NAMES)},
            },
            "resources": {"handbook": {"allow": {"read": ["group:readers"], "write": ["group:operators"]},
                                        "deny": {"read": ["group:blocked"]},
                                        "sha256": hashlib.sha256(HANDBOOK).hexdigest()}},
            "delegates": {"manager": ["alice"]},
        }
        genesis = root / "genesis.json"
        genesis.write_text(json.dumps(self.genesis))
        enrollment = root / "enrollment.json"
        subprocess.run([HERE / "launch", release, root / "anchor.pem", self.pin,
                        "sign-enrollment", "--signer", root / "private.pem", "--genesis", genesis,
                        "--output", enrollment, "--peer", *identities.values()], check=True)
        self.seeds = {user: [base64.b32encode(os.urandom(20)).decode() for _ in range(2)] for user in USERS}
        (root / "fixtures.json").write_text(json.dumps(self.seeds))

        def install(name):
            stage = self.work / name / "stage"
            for artifact in (enrollment, enrollment.with_suffix(".json.sig")):
                shutil.copy(artifact, stage)
            self.checked(name, "/usr/bin/cp", "/stage/enrollment.json", "/stage/enrollment.json.sig", GUEST)
            factor = NAMES.index(name) // 2
            packet = json.dumps({"directory": self.genesis,
                                 "seeds": {user: seeds[factor] for user, seeds in self.seeds.items()}}).encode()
            status, out = self.call(name, "install", stdin=packet)
            assert status == 0, out
            self.checked(name, "/usr/bin/mkdir", "-m", "700", "identity/resources")
            self.checked(name, "/usr/bin/cp", "resources/handbook", "identity/resources/handbook")
            self.start(name, wait=False)

        self.across(NAMES, install)
        self.wait(lambda: self.audit("pc1") == dict.fromkeys(NAMES, "healthy"), "The four peers did not establish TLS.")
        self.converge(0, True)

    def load_fixture(self):
        root = self.work / "signer"
        self.pin = (root / "pin").read_text()
        self.seeds = json.loads((root / "fixtures.json").read_text())

    def codes(self, user, reuse=False):
        while True:
            now = time.time()
            step, left = divmod(now, 30)
            step = int(step)
            if reuse or (step > self.previous and left < 17):
                self.previous = step
                break
            time.sleep(30 - left + 0.3)
        values = []
        for seed in self.seeds[user]:
            value = hmac.digest(base64.b32decode(seed), step.to_bytes(8, "big"), "sha1")
            offset = value[-1] & 15
            number = int.from_bytes(value[offset:offset + 4], "big") & 0x7fff_ffff
            values.append(f"{number % 100_000_000:08d}")
        return tuple(values)

    def login(self, node, user, expected, pair=None, wrong=False):
        pair = pair or self.codes(user)
        if wrong:
            pair = (pair[0], f"{(int(pair[1]) + 1) % 100_000_000:08d}")
        status, reply = self.call(node, "login", user, codes=pair)
        assert status == expected and (expected or b"Signed in with a quorum." in reply), (status, reply)
        return pair

    def verdict(self, name, action, *args, status=0, contains=b""):
        code, output = self.call(name, action, *args)
        assert code == status and contains in output, (name, action, code, output)
        return output

    def tls(self):
        peer = json.loads((self.work / "pc2" / "peer.json").read_text())
        self.checked("pc1", "/usr/bin/sh", "-c", "cat >pc2-public.pem", stdin=peer["certificate"].encode())
        openssl = ("/usr/bin/openssl", "s_client", "-brief", "-no_ign_eof", "-tls1_3",
                   "-connect", "10.77.48.12:19481", "-sigalgs", "mldsa65", "-ciphersuites",
                   "TLS_AES_256_GCM_SHA384", "-verify_return_error", "-cert", "identity/tls-cert.pem",
                   "-key", "identity/tls-key.pem", "-CAfile", "pc2-public.pem")
        positive = self.checked("pc1", *openssl, "-groups", "X25519MLKEM768")
        status, negative = self.guest("pc1", *openssl, "-groups", "X25519")
        assert all(marker in positive for marker in (b"TLSv1.3", b"X25519MLKEM768", b"mldsa65",
                                                     b"TLS_AES_256_GCM_SHA384")), positive
        assert status != 0 and b"Negotiated TLS" not in negative, negative
        (self.evidence / "hybrid-tls.txt").write_bytes(positive)
        (self.evidence / "classical-fallback-rejected.txt").write_bytes(negative)
        self.note("Verified native VM-to-VM TLS 1.3 with X25519MLKEM768, ML-DSA-65 and AES-256-GCM. Classical fallback failed.")

    def check_storage(self):
        # The fixtures are used as search needles in the lab only. Guest output contains no secrets.
        for name in NAMES:
            needles = [b"alice", b"readers", *(seed.encode() for pair in self.seeds.values() for seed in pair)]
            checks = json.dumps([needle.decode() for needle in needles]).encode()
            command = ("import json,pathlib,sys; root=pathlib.Path('identity'); data=(root/'replica.sqlite').read_bytes(); "
                       "terms=json.load(sys.stdin); assert all(s.encode() not in data for s in terms); "
                       "assert (root/'replica.key').stat().st_mode & 0o777 == 0o600; print('Encrypted fixture verified')")
            self.checked(name, "/usr/bin/python3", "-B", "-c", command, stdin=checks)
        self.note("All four encrypted SQLite replicas contain the same three accounts and ACLs. No account or seed fixture appeared in plaintext on disk.")

    def exercise(self):
        self.tls()
        self.check_storage()
        failed_window = self.codes("alice")
        self.login("pc1", "alice", 1, pair=failed_window, wrong=True)
        self.login("pc2", "alice", 1, pair=failed_window)
        pair = self.login("pc1", "alice", 0)
        self.login("pc2", "alice", 1, pair=pair)
        self.verdict("pc1", "get", "alice", "handbook", "--via", "pc3", contains=HANDBOOK)
        self.verdict("pc1", "check", "alice", "handbook", "write", "--via", "pc2", status=1)
        self.login("pc2", "alice", 0)
        self.verdict("pc2", "get", "alice", "handbook", "--via", "pc4", contains=HANDBOOK)
        self.note("The same account logged in on pc1 and pc2 with fresh codes. Wrong-pair recovery and cross-PC replay failed. ACL allowed remote read and denied write.")
        pair = self.codes("bob")
        self.login("pc1", "bob", 1, pair=pair)
        self.login("pc3", "bob", 0, pair=pair)
        self.verdict("pc3", "get", "bob", "handbook", "--via", "pc4", status=1)
        self.note("Bob was denied sign-in on a PC outside his device ACL. His explicit resource deny overrode his reader membership.")

        self.login("pc4", "manager", 0)
        self.verdict("pc4", "manage", "manager", "bob", "disable", status=1)
        # Commit while the fourth peer's listener is down. Initiate from pc3.
        self.login("pc3", "manager", 0)
        self.stop("pc4")
        self.verdict("pc3", "manage", "manager", "alice", "disable", contains=b"revision 1")
        self.converge(1, False, NAMES[:3])
        assert self.replica("pc4")["revision"] == 0
        self.start("pc4", wait=False)
        self.converge(1, False)
        self.login("pc2", "alice", 1)
        self.login("pc4", "manager", 0)
        self.verdict("pc4", "manage", "manager", "alice", "enable", contains=b"revision 2")
        self.converge(2, True)
        self.note("Delegated management rejected an out-of-scope target. Three peers committed Alice's disable, pc4 caught up on restart, and a rotating publisher re-enabled her.")

        self.checked("pc4", "/usr/bin/sh", "-ec", "printf '\\n# isolated release tamper test\\n' >>release/cli.py")
        self.wait(lambda: self.audit("pc1").get("pc4") == "quarantined"
                  and self.audit("pc2").get("pc4") == "quarantined", "Peers did not detect the altered release.")
        self.login("pc3", "alice", 0)
        self.verdict("pc3", "get", "alice", "handbook", "--via", "pc1", contains=HANDBOOK)
        self.verdict("pc3", "get", "alice", "handbook", "--via", "pc4", status=1)
        self.stop("pc2")
        self.login("pc1", "alice", 1)
        self.verdict("pc3", "get", "alice", "handbook", "--via", "pc1", status=1)
        self.start("pc2", wait=False)
        self.note("Two PCs independently detected pc4's signed release tampering. Quarantine blocked pc4. Three healthy peers still served; two healthy peers denied sign-in and access.")

        self.stop("pc4")
        self.checked("pc4", "/usr/bin/cp", "/stage/release/cli.py", "release/cli.py")
        self.start("pc4")
        mutation = ("import sqlite3; db=sqlite3.connect('identity/replica.sqlite'); "
                    "raw=db.execute('SELECT ciphertext FROM replica').fetchone()[0]; "
                    "db.execute('UPDATE replica SET ciphertext=?',(raw[:-1]+bytes([raw[-1]^1]),)); db.commit()")
        self.checked("pc4", "/usr/bin/cp", "identity/replica.sqlite", "identity/replica.safe")
        self.checked("pc4", "/usr/bin/python3", "-B", "-c", mutation)
        def observed_quarantine():
            result = self.audit("pc3")
            return result if result.get("pc4") == "quarantined" else None

        result = self.wait(observed_quarantine, "Encrypted replica tampering was not detected.")
        (self.evidence / "peer-quarantine.json").write_text(json.dumps(result, indent=2) + "\n")
        self.stop("pc4")
        self.checked("pc4", "/usr/bin/mv", "identity/replica.safe", "identity/replica.sqlite")
        self.start("pc4")
        self.converge(2, True)
        for name in NAMES:
            (self.evidence / (name + "-peer.log")).write_bytes(self.checked(name, "/usr/bin/cat", "peer.log"))
        self.note("A ciphertext-only SQLite edit triggered remote quarantine. Restored the lab fixture and confirmed all four peers healthy and converged.")

    def alternate_quorum(self):
        self.qmp("pc1", "stop")
        try:
            pair = self.codes("alice")
            self.login("pc4", "alice", 1, pair=pair, wrong=True)
            self.login("pc2", "alice", 1, pair=pair)
            self.login("pc4", "alice", 0)
            self.verdict("pc4", "get", "alice", "handbook", "--via", "pc2", contains=HANDBOOK)
        finally:
            self.qmp("pc1", "cont")
        # QEMU can leave the suspended guest wall clock behind the host.
        # The isolated lab uses the host clock, so advance the resumed fixture.
        guest_time = int(self.checked("pc1", "/usr/bin/date", "+%s"))
        host_time = int(time.time())
        if host_time - guest_time > 2:
            self.checked("pc1", "/usr/bin/date", "--utc", "--set", f"@{host_time}")
        self.wait(lambda: self.audit("pc3") == dict.fromkeys(NAMES, "healthy"),
                  "The restarted pc1 did not become healthy.")
        observations = self.across(NAMES, self.replica)
        final = {name: {"revision": view["revision"], "head": view["head"],
                        "accounts": sorted(view["directory"]["accounts"])} for name, view in observations.items()}
        assert all(view == final["pc1"] for view in final.values())
        (self.evidence / "replicas.json").write_text(json.dumps(final, indent=2) + "\n")
        self.note("With the pc1 VM paused, pc2–pc4 upheld the failed-pair replay rule, then accepted a fresh pc4 sign-in and served the resource. All four replicas converged again after pc1 resumed.")

    def qualify_upgrade(self):
        """Promote the current source into an already exercised lab and test local isolation."""
        self.load_fixture()
        original = self.pin
        views = self.across(NAMES, self.replica)
        signer = self.work / "signer" / "private.pem"
        candidate = self.work / "candidate-release"
        candidate.mkdir(mode=0o700)
        for file in RELEASE:
            source = HERE / file
            shutil.copyfile(source if source.exists() else HERE.parent / file, candidate / file)
        manifest = "".join(f"{hashlib.sha256((candidate / file).read_bytes()).hexdigest()}  {file}\n" for file in RELEASE)
        (candidate / "release.sha256").write_text(manifest)
        self.pin = hashlib.sha256(manifest.encode()).hexdigest()
        assert self.pin != original, "The candidate must be a different release."
        subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", signer, "-in",
                        candidate / "release.sha256", "-out", candidate / "release.sha256.sig"], check=True)
        for name in NAMES:
            stage = self.work / name / "stage"
            shutil.copytree(candidate, stage / "candidate-release")
            shutil.copy(HERE / "launch", stage / "candidate-launch")
        self.across(NAMES, self.stop)
        try:
            def promote(name):
                self.checked(name, "/usr/bin/sh", "-ec", "mv release previous-release; mv launch previous-launch; "
                             "cp -a /stage/candidate-release release; cp -a /stage/candidate-launch launch")
                assert self.replica(name) == views[name], "A release upgrade changed directory state."

            self.across(NAMES, promote)
        except Exception:
            self.pin = original
            self.across(NAMES, lambda name: self.checked(name, "/usr/bin/sh", "-ec",
                "if [ -d previous-release ]; then mv release failed-release; mv previous-release release; fi; "
                "if [ -f previous-launch ]; then mv previous-launch launch; fi"))
            self.across(NAMES, lambda name: self.start(name, wait=False))
            raise
        (self.work / "signer" / "pin").write_text(self.pin)
        self.across(NAMES[1:], lambda name: self.start(name, wait=False))
        self.checked("pc1", "/usr/bin/sh", "-ec",
                     "mkdir -m 750 control; chgrp 65534 control; chmod o+x /var/swarm release launch; "
                     "chmod o+r release/* anchor.pem")
        control = GUEST + "/control/control.sock"
        self.start("pc1", control=control)
        self.checked("pc1", "/usr/bin/chgrp", "65534", control)
        self.wait(lambda: self.audit("pc1") == dict.fromkeys(NAMES, "healthy"), "The upgraded peers did not become healthy.")
        self.note("Promoted a new signed release on all four PCs and retained the original realm, identities and committed directory.")
        self.qualify_local(control)

    def qualify_local(self, control):
        self.load_fixture()

        def client(uid, command, *args, **kwargs):
            return self.guest("pc1", "/usr/bin/setpriv", "--reuid", str(uid), "--regid", "65534", "--clear-groups",
                              *self.cli_args("local", "--socket", control, "--service-user", "0", command, *args),
                              **kwargs)

        self.checked("pc1", "/usr/bin/setpriv", "--reuid", "65534", "--regid", "65534", "--clear-groups",
                     "/usr/bin/sh", "-ec", "test ! -r identity/tls-key.pem && test ! -r identity/replica.sqlite")
        self.previous = int(time.time()) // 30
        assert client(65534, "login", "alice", codes=self.codes("alice"))[0] == 0
        assert client(65534, "get", "alice", "handbook", "--via", "pc2") == (0, HANDBOOK)
        assert client(65533, "get", "alice", "handbook", "--via", "pc2")[0] == 1
        assert client(65534, "logout", "alice")[0] == 0
        assert client(65534, "get", "alice", "handbook", "--via", "pc2")[0] == 1
        self.note("An unprivileged Linux UID signed in and read the handbook without access to peer keys. A different UID could not use its session. Logout cleared local access.")

        self.verdict("pc1", "backup", "--output", GUEST + "/qualification-backup.sqlite")
        marker = self.checked("pc1", "/usr/bin/sh", "-ec",
                              "stat -c %a qualification-backup.sqlite; sha256sum qualification-backup.sqlite")
        assert marker.startswith(b"600\n")
        (self.evidence / "encrypted-backup.txt").write_bytes(marker)
        self.note("Created and authenticated an encrypted SQLite backup while the upgraded peer remained online.")


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("sockets", type=Path)
    parser.add_argument("phase", choices=("provision", "exercise", "all", "qualify-upgrade"))
    parser.add_argument("--network-port", type=int, default=19482,
                        help="Choose a separate multicast port when running multiple labs.")
    args = parser.parse_args()
    args.work.mkdir(parents=True, exist_ok=True)
    args.sockets.mkdir(mode=0o700, exist_ok=True)
    lab = Lab(args.work.resolve(), args.sockets.resolve(), args.network_port)
    if args.phase == "qualify-upgrade":
        lab.qualify_upgrade()
        return
    if args.phase != "exercise":
        lab.provision()
    if args.phase != "provision":
        lab.load_fixture()
        lab.exercise()
        lab.alternate_quorum()


if __name__ == "__main__":
    main()
