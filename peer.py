"""Private directory peer and operator CLI."""

import argparse
import base64
import getpass
import hashlib
import json
import logging
import os
import secrets
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ad_ldap import ActiveDirectory
from directory import (
    AUTH_FAILED,
    DENIED,
    Directory,
    Guard,
    IntegrityError,
    Policy,
    Store,
    identifier,
    private_read,
    private_write,
    read_bounded,
    require,
    token_valid,
)
from transport import (
    activated_listener,
    connect_peer,
    listen_peer,
    peer_id,
    private_endpoint,
    read_frame,
    tls_context,
    verify_connection,
    write_frame,
)

MAX_RESOURCE = 48 * 1024
LOGGER = logging.getLogger("private-directory")
NETWORK_ERRORS = (OSError, EOFError, ValueError)


class Peer:
    def __init__(self, args):
        self.node = args.node.resolve()
        stat = self.node.stat()
        require(self.node.is_dir() and stat.st_mode & 0o077 == 0 and stat.st_uid == os.getuid(),
                "Unsafe peer directory permissions.")
        self.guard = Guard(args.release, args.pin, args.anchor, args.policy.resolve())
        self.policy = self.guard.policy
        self.public_path = self.node / "peer.json"
        self.cert_path = self.node / "tls-cert.pem"
        self.key_path = self.node / "tls-key.pem"
        public_raw = read_bounded(self.public_path, 20000)
        public = json.loads(public_raw)
        self.self_id = peer_id(public["certificate"])
        require(self.policy.peers.get(self.self_id) == public, "Local peer is absent from signed policy.")
        local_cert = read_bounded(self.cert_path, 16000)
        require(peer_id(local_cert.decode()) == self.self_id, "Local TLS certificate changed.")
        self.endpoint = private_endpoint(public["ip"], public["port"])
        self.identity_files = {
            self.public_path: public_raw, self.cert_path: local_cert,
            self.key_path: private_read(self.key_path, 16384),
        }
        self.store = Store(self.node / "state.sqlite", args.state_key or self.node / "state.key", self.self_id)
        self.store.accept(self.policy)
        self.directory = Directory(self.self_id, self.policy, self.store)
        self.client_tls = None
        self.server_tls = None

    def check(self):
        self.guard.check()
        for path, previous in self.identity_files.items():
            current = private_read(path, 20000) if path == self.key_path else read_bounded(path, 20000)
            require(current == previous, "Local peer identity files changed.")
        self.directory.confirm_state()

    def configure_tls(self, server=False):
        if server:
            self.configure_ad()
        pem = [record["certificate"] for record in self.policy.peers.values()]
        self.client_tls = tls_context(self.cert_path, self.key_path, pem, server=False)
        if server:
            self.server_tls = tls_context(self.cert_path, self.key_path, pem, server=True)
        self.check()

    def configure_ad(self):
        if self.policy.ad and any(user["verifier"] == self.self_id for user in self.policy.users.values()):
            try:
                self.directory.ad = ActiveDirectory(
                    self.policy.ad, self.node / "ad-ca.pem", self.node / "ad-bind.secret"
                )
            except (OSError, ValueError) as error:
                raise IntegrityError(
                    "Live AD configuration failed. Check ldapsearch, the pinned ad-ca.pem and ad-bind.secret."
                ) from error

    def call(self, target, request, local=False, prompt=None):
        self.check()
        request = {**request, "policy": self.policy.stamp}
        if target == self.self_id and local:
            if prompt:
                request.update(prompt())
            return self.dispatch(self.self_id, request)
        peer = self.policy.peers[target]
        with connect_peer(peer["ip"], peer["port"]) as stream:
            with self.client_tls.wrap_socket(stream) as secured:
                verify_connection(secured, peer["certificate"])
                if prompt:
                    request.update(prompt())
                self.check()
                write_frame(secured, request)
                secured.settimeout(240)
                response = read_frame(secured)
                self.check()
                return response

    def dispatch(self, caller, request):
        self.check()
        if caller not in self.policy.peers or request.get("policy") != self.policy.stamp:
            return DENIED
        operation = request.get("op")
        user = request.get("user")
        if not identifier(user):
            return AUTH_FAILED if operation in ("login", "activate") else DENIED
        account = self.policy.users.get(user)
        if operation in ("login", "activate"):
            return self.directory.authenticate(caller, user, request.get("code_a"), request.get("code_b"),
                                               activate=operation == "activate")
        if operation == "logout":
            if not account or account["verifier"] != self.self_id or caller not in account["devices"]:
                return DENIED
            return {"ok": self.directory.logout(user, caller, request.get("token"))}
        resource = request.get("resource")
        action = "read" if operation == "get" else request.get("action")
        token = request.get("token")
        if not identifier(resource) or not identifier(action) or not token_valid(token):
            return DENIED
        rules = self.policy.resources.get(resource)
        if not account or not rules:
            return DENIED
        verifier = account["verifier"]
        if operation == "validate":
            device = request.get("device")
            if caller != rules["owner"] or verifier != self.self_id or not isinstance(device, str):
                return DENIED
            return {"ok": self.directory.authorized_session(user, device, resource, action, token)}
        if operation not in ("get", "check") or rules["owner"] != self.self_id:
            return DENIED
        if caller not in account["devices"] or not rules["allow"].get(action):
            return DENIED
        if not self.policy.ad and not self.policy.allows(user, caller, resource, action):
            return DENIED

        validation = {"op": "validate", "user": user, "device": caller, "resource": resource,
                      "action": action, "token": token}
        try:
            verdict = self.call(verifier, validation, local=True)
        except NETWORK_ERRORS:
            LOGGER.warning("Verifier connection failed. Access denied.")
            return DENIED
        if verdict.get("ok") is not True:
            return DENIED
        if operation == "check":
            return {"ok": True}
        if "sha256" not in rules:
            return DENIED
        content = read_bounded(self.node / "resources" / resource, MAX_RESOURCE)
        require(hashlib.sha256(content).hexdigest() == rules["sha256"], "Protected resource content changed.")
        return {"ok": True, "content": base64.b64encode(content).decode("ascii")}

    def serve_stream(self, stream, capacity):
        try:
            with stream:
                stream.settimeout(15)
                self.check()
                with self.server_tls.wrap_socket(stream, server_side=True) as secured:
                    caller = "p-" + hashlib.sha256(secured.getpeercert(binary_form=True)).hexdigest()
                    peer = self.policy.peers.get(caller)
                    if not peer:
                        return
                    verify_connection(secured, peer["certificate"])
                    request = read_frame(secured, timeout=90)
                    response = self.dispatch(caller, request)
                    self.check()
                    write_frame(secured, response)
                    LOGGER.info("Request %s", "accepted" if response.get("ok") is True else "denied")
        except IntegrityError as error:
            quarantine(error)
        except ssl.SSLError as error:
            LOGGER.info("TLS connection refused (%s)", error.reason or "peer identity policy")
        except NETWORK_ERRORS:
            LOGGER.info("Connection closed without completing a request")
        finally:
            capacity.release()

    def watch_integrity(self):
        while True:
            try:
                self.check()
            except (IntegrityError, OSError) as error:
                quarantine(error)
            time.sleep(5)

    def serve(self, socket_activated, idle_timeout):
        self.configure_tls(server=True)
        source = activated_listener(self.endpoint) if socket_activated else listen_peer(*self.endpoint)
        with source as listener, ThreadPoolExecutor(max_workers=16) as workers:
            LOGGER.info("Peer %s ready on %s port %d", self.self_id, *self.endpoint)
            threading.Thread(target=self.watch_integrity, daemon=True).start()
            capacity = threading.BoundedSemaphore(16)
            active = set()
            listener.settimeout(idle_timeout if socket_activated else None)
            while True:
                active = {task for task in active if not task.done()}
                try:
                    stream, _ = listener.accept()
                except TimeoutError:
                    if not any(not task.done() for task in active):
                        return
                    continue
                if not capacity.acquire(blocking=False):
                    stream.close()
                    continue
                active.add(workers.submit(self.serve_stream, stream, capacity))


class ConsolePeer(Peer):
    """Single-account certificate broker for the isolated Windows lab."""

    user = "totpconsole"
    resource = "windows-console"
    config_pin = "4743030cc1ce1344b9706750dd2e06c1e694db3470b78b30ede297e80198c9e9"

    def __init__(self, args):
        super().__init__(args)
        self.issuer = args.issuer.resolve()
        stat = self.issuer.stat()
        require(self.issuer.is_dir() and stat.st_uid == os.getuid() and stat.st_mode & 0o077 == 0,
                "The lab issuer directory must be private.")
        account = self.policy.users.get(self.user)
        rules = self.policy.resources.get(self.resource)
        require(self.policy.ad and self.policy.ad["host"] == "dc1.ad.example.test"
                and self.endpoint[0] == "172.30.190.30" and set(self.policy.users) == {self.user}
                and account["verifier"] == self.self_id and len(account["devices"]) == 1
                and rules and rules["owner"] == self.self_id,
                "The console broker requires the single-account Windows lab policy.")
        self.device = account["devices"][0]
        require(self.policy.peers[self.device]["ip"] == "172.30.190.20", "Only APP01 is enrolled for the console.")
        self.csr = read_bounded(self.issuer / "tpm-csr.pem", 8192)
        require(hashlib.sha256(self.csr).hexdigest() == rules.get("sha256"), "The enrolled TPM CSR changed.")
        self.issuer_files = {path: private_read(self.issuer / path, 16384)
                             for path in ("issuer.cnf", "issuer.pem", "issuer-key.pem")}
        require(hashlib.sha256(self.issuer_files["issuer.cnf"]).hexdigest() == self.config_pin,
                "The restricted lab certificate template changed.")
        self.issue_lock = threading.Lock()

    def check(self):
        super().check()
        for path, original in self.issuer_files.items():
            require(private_read(self.issuer / path, 16384) == original, "The lab issuer files changed.")

    def dispatch(self, caller, request):
        self.check()
        if (caller != self.device or request.get("policy") != self.policy.stamp
                or request.get("user") != self.user
                or set(request) != {"op", "user", "policy", "code_a", "code_b"}):
            return DENIED
        operation = request.get("op")
        if operation == "activate":
            return self.directory.authenticate(caller, self.user, request["code_a"], request["code_b"], activate=True)
        if operation != "windows-logon":
            return DENIED
        result = self.directory.authenticate(caller, self.user, request["code_a"], request["code_b"])
        if result.get("ok") is not True:
            return result
        token = result["token"]
        try:
            if not self.directory.authorized_session(self.user, caller, self.resource, "sign-in", token):
                return DENIED
            return self.issue_certificate()
        finally:
            self.directory.logout(self.user, caller, token)

    def issue_certificate(self):
        try:
            with self.issue_lock, tempfile.TemporaryDirectory(dir=self.issuer) as scratch:
                self.check()
                csr = Path(scratch) / "approved.csr"
                leaf = Path(scratch) / "certificate.pem"
                csr.write_bytes(self.csr)
                now = datetime.now(timezone.utc)
                subprocess.run([
                    "/usr/bin/openssl", "ca", "-batch", "-notext", "-config", "issuer.cnf", "-in", csr,
                    "-out", leaf, "-startdate", (now - timedelta(seconds=30)).strftime("%y%m%d%H%M%SZ"),
                    "-enddate", (now + timedelta(minutes=2)).strftime("%y%m%d%H%M%SZ"),
                ], cwd=self.issuer, env={"OPENSSL_CONF": "/dev/null"}, check=True, timeout=5,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                der = ssl.PEM_cert_to_DER_cert(read_bounded(leaf, 8192).decode("ascii"))
        except (OSError, ValueError, subprocess.SubprocessError):
            LOGGER.error("The lab certificate could not be issued.")
            return DENIED
        # Log-only fingerprint for correlating lab issuance evidence. The
        # verifier pins the full certificate, never this digest.
        LOGGER.info("Issued lab sign-in certificate thumbprint %s", hashlib.sha256(der).hexdigest())
        return {"ok": True, "certificate": base64.b64encode(der).decode("ascii")}


def quarantine(error):
    LOGGER.critical("Peer quarantined after integrity failure: %s", error)
    os._exit(3)


def initialize(args):
    node = args.node.resolve()
    require(not node.exists(), "Choose a new peer directory.")
    key_path = args.state_key or node / "state.key"
    require(not key_path.exists(), "Choose a new local state seal key path.")
    ip, port = private_endpoint(args.ip, args.port)
    node.mkdir(mode=0o700)
    subprocess.run(
        ["openssl", "req", "-new", "-x509", "-newkey", "ML-DSA-65", "-noenc",
         "-subj", "/CN=Private directory peer " + secrets.token_hex(16), "-days", "90",
         "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "keyUsage=critical,digitalSignature",
         "-keyout", str(node / "tls-key.pem"), "-out", str(node / "tls-cert.pem")],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15,
    )
    private_write(key_path, os.urandom(32))
    record = {"ip": ip, "port": port, "certificate": (node / "tls-cert.pem").read_text()}
    private_write(node / "peer.json", (json.dumps(record, indent=2) + "\n").encode())
    identity = peer_id(record["certificate"])
    Store(node / "state.sqlite", key_path, identity).initialize()
    (node / "resources").mkdir(mode=0o700)
    print(identity)


def draft(args):
    records = [json.loads(read_bounded(path, 20000)) for path in (args.verifier, args.device, args.owner)]
    verifier, device, owner = [peer_id(record["certificate"]) for record in records]
    data = {
        "revision": args.revision, "expires": int(time.time()) + args.hours * 3600,
        "peers": {peer_id(record["certificate"]): record for record in records},
        "users": {args.user: {"verifier": verifier, "devices": [device], "groups": ["staff"]}},
        "resources": {
            args.resource: {"owner": owner, "allow": {"read": ["group:staff"]}, "deny": {},
                            "sha256": hashlib.sha256(read_bounded(args.file, MAX_RESOURCE)).hexdigest()},
        },
    }
    raw = (json.dumps(data, indent=2) + "\n").encode()
    Policy(raw)
    sys.stdout.buffer.write(raw)


def update_from_ad(args):
    policy = json.loads(read_bounded(args.base, 1 << 20))
    users = json.loads(read_bounded(args.users, 1 << 20).decode("utf-8-sig"))
    require(isinstance(policy, dict) and type(policy.get("revision")) is int
            and args.revision > policy["revision"], "Choose a revision newer than the base policy.")
    require(isinstance(users, dict) and all(
        isinstance(record, dict) and "ad_sid" in record for record in users.values()
    ), "The AD export must contain one native SID per included user.")
    policy.update(revision=args.revision, expires=int(time.time()) + args.minutes * 60, users=users)
    if args.connection:
        policy["ad"] = json.loads(read_bounded(args.connection, 65536).decode("utf-8-sig"))
    raw = (json.dumps(policy, indent=2) + "\n").encode()
    Policy(raw)
    sys.stdout.buffer.write(raw)


def collect_codes():
    return {
        "code_a": getpass.getpass("8-digit code from authenticator A: "),
        "code_b": getpass.getpass("8-digit code from authenticator B: "),
    }


def client(peer, args):
    operation, user = args.command, args.user
    account = peer.policy.users.get(user)
    require(account and peer.self_id in account["devices"], "This device is not enrolled for the user.")
    request = {"op": operation, "user": user}
    target = account["verifier"]
    prompt = None
    if operation in ("activate", "login"):
        require(sys.stdin.isatty(), "Run sign-in from an interactive terminal.")
        prompt = collect_codes
    elif operation in ("get", "check"):
        resource = peer.policy.resources.get(args.resource)
        require(resource, "Unknown resource.")
        target = resource["owner"]
        request["resource"] = args.resource
        if operation == "check":
            request["action"] = args.action
    if operation not in ("activate", "login"):
        with peer.store.transaction(write=False) as state:
            peer.directory.assert_policy(state)
            saved = state.get("client_sessions", {}).get(user)
        require(saved and saved["expires"] > time.time() and saved["policy"] == peer.policy.stamp,
                "Sign in from this device first.")
        request["token"] = saved["token"]

    needs_verifier = operation in ("get", "check") and account["verifier"] != peer.self_id
    if target != peer.self_id or needs_verifier:
        peer.configure_tls()
    if target == peer.self_id:
        peer.configure_ad()
    result = peer.call(target, request, local=True, prompt=prompt)
    if result.get("ok") is not True:
        print(result.get("error", "Access denied."), file=sys.stderr)
        if type(result.get("retry_after")) is int:
            print(f"Try again in {result['retry_after']} seconds.", file=sys.stderr)
        return 1
    if operation in ("login", "logout"):
        with peer.store.transaction() as state:
            peer.directory.assert_policy(state)
            sessions = state.setdefault("client_sessions", {})
            if operation == "login":
                require(token_valid(result.get("token")) and type(result.get("expires")) is int,
                        "Invalid session response.")
                sessions[user] = {"token": result["token"], "expires": result["expires"],
                                  "policy": peer.policy.stamp}
            else:
                sessions.pop(user, None)
    if operation == "get":
        sys.stdout.buffer.write(base64.b64decode(result["content"], validate=True))
    else:
        print({"activate": "Both authenticators activated.", "login": "Signed in.",
               "check": "Access allowed.", "logout": "Signed out."}[operation])
    return 0


def valid_name(value):
    if not identifier(value):
        raise argparse.ArgumentTypeError("Use 1–48 lowercase letters, digits, underscores or hyphens, starting with a letter.")
    return value


def parser():
    root = argparse.ArgumentParser(description="Private directory and per-resource authorization")
    for key in ("anchor", "release", "pin"):
        root.add_argument("--" + key, required=True, type=str if key == "pin" else Path,
                          help=argparse.SUPPRESS)
    commands = root.add_subparsers(dest="command", required=True)
    for name in ("init", "serve", "serve-console", "verify", "verify-ad", "enroll", "revoke", "disable", "activate",
                 "login", "get", "check", "logout"):
        command = commands.add_parser(name)
        command.add_argument("--node", required=True, type=Path)
        command.add_argument("--state-key", type=Path)
        if name == "init":
            command.add_argument("--ip", required=True)
            command.add_argument("--port", type=int, default=9443)
        if name in ("serve", "serve-console"):
            command.add_argument("--socket-activated", action="store_true")
            command.add_argument("--idle-timeout", type=int, default=60)
        if name == "serve-console":
            command.add_argument("--issuer", required=True, type=Path)
        if name != "init":
            command.add_argument("--policy", required=True, type=Path)
        if name not in ("init", "serve", "serve-console", "verify"):
            command.add_argument("user", type=valid_name)
        if name in ("get", "check"):
            command.add_argument("resource", type=valid_name)
        if name == "check":
            command.add_argument("action", type=valid_name)
    policy = commands.add_parser("draft-policy")
    for key in ("verifier", "device", "owner", "file"):
        policy.add_argument("--" + key, required=True, type=Path)
    policy.add_argument("--user", type=valid_name, default="alice")
    policy.add_argument("--resource", type=valid_name, default="handbook")
    policy.add_argument("--revision", type=int, default=1)
    policy.add_argument("--hours", type=int, default=24)
    sync = commands.add_parser("sync-ad", help="Draft a new policy from a Windows AD user export")
    sync.add_argument("--base", required=True, type=Path)
    sync.add_argument("--users", required=True, type=Path)
    sync.add_argument("--connection", type=Path, help="Signed-policy input exported by Export-PrivateAdConnection")
    sync.add_argument("--revision", type=int, required=True)
    sync.add_argument("--minutes", type=int, default=15)
    return root


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    args = parser().parse_args()
    # The verified bootstrap changes into the release directory before starting.
    # Use absolute paths for peer data and the separately distributed policy.
    try:
        if args.command == "init":
            initialize(args)
            return 0
        if args.command == "draft-policy":
            draft(args)
            return 0
        if args.command == "sync-ad":
            update_from_ad(args)
            return 0
        peer = ConsolePeer(args) if args.command == "serve-console" else Peer(args)
        peer.check()
        if args.command in ("serve", "serve-console"):
            require(5 <= args.idle_timeout <= 600, "Idle timeout must be between 5 and 600 seconds.")
            peer.serve(args.socket_activated, args.idle_timeout)
        elif args.command == "verify":
            print(f"Integrity verified for {peer.self_id} at policy revision {peer.policy.revision}.")
        elif args.command == "verify-ad":
            account = peer.policy.users.get(args.user)
            require(account and account["verifier"] == peer.self_id, "Use this user's designated verifier.")
            peer.configure_ad()
            require(peer.directory.ad is not None, "Signed live AD configuration is required.")
            groups = peer.directory.ad.groups(args.user, account)
            require(groups is not None, "The DC, bind account or user could not be validated.")
            print("Live AD identity verified. Mapped groups: " + (", ".join(sorted(groups)) or "(none)"))
        elif args.command == "enroll":
            require(sys.stdout.isatty(), "Provision authenticators from an interactive terminal.")
            print("Place each seed on a separate authenticator. Select SHA-1, 8 digits and a 30-second period.")
            for label, seed in zip(("A", "B"), peer.directory.provision(args.user)):
                print(f"{label}  {seed}")
            LOGGER.info("Enrollment opened for %s", args.user)
        elif args.command in ("revoke", "disable"):
            peer.directory.revoke(args.user, disable=args.command == "disable")
            LOGGER.info("Operator %s completed for %s", args.command, args.user)
        else:
            return client(peer, args)
        return 0
    except (IntegrityError, OSError, RuntimeError, EOFError, ValueError, KeyError, subprocess.SubprocessError) as error:
        # Never include submitted codes, tokens, or raw request data.
        LOGGER.error("%s", str(error) if isinstance(error, IntegrityError) else "Peer operation failed.")
        return 3 if isinstance(error, IntegrityError) else 1
    except KeyboardInterrupt:
        return 130
