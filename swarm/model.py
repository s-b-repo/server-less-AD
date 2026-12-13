"""Trust configuration, signed proofs, and encrypted state for a private swarm."""

import base64
from contextlib import closing, contextmanager
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import subprocess
import tempfile
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

from directory import IntegrityError, encode, identifier, private_write, require
from transport import private_endpoint

QUORUM = 3
FORMAT = "private-directory-swarm-v1"
MAX_HISTORY = 2048
STEP = 30
SESSION_STEPS = 10
HEX = re.compile(r"[0-9a-f]{64}")
MAX_STATE = 48 * 1024 * 1024
SIGNED_TYPE = "ML-DSA-65 Public-Key:"


class BusyReplica(OSError):
    """A temporary SQLite lock is not evidence of corruption."""


def read_local(path, limit, private=False):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode), "Expected a regular swarm file.")
        if private:
            require(info.st_uid == os.getuid() and info.st_mode & 0o077 == 0,
                    "Unsafe private swarm file permissions.")
        data = stream.read(limit + 1)
    require(len(data) <= limit, "Swarm file exceeds its size limit.")
    return data


def digest(value):
    return hashlib.sha256(encode(value)).hexdigest()


def hex_digest(value):
    return isinstance(value, str) and HEX.fullmatch(value) is not None


def run_openssl(*args, input_data=None):
    return subprocess.run(["openssl", *map(str, args)], input=input_data, capture_output=True,
                          env={"PATH": "/usr/bin:/bin", "OPENSSL_CONF": "/dev/null"}, timeout=8)


def sign(key, value):
    data = encode([FORMAT, value])
    with tempfile.TemporaryDirectory(prefix="swarm-sign-") as scratch:
        message = Path(scratch, "message")
        message.write_bytes(data)
        result = run_openssl("pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", message)
    require(result.returncode == 0 and len(result.stdout) == 3309, "ML-DSA-65 signing failed.")
    return base64.b64encode(result.stdout).decode("ascii")


def verify(key, value, signature):
    if not isinstance(signature, str) or len(signature) != 4412:
        return False
    try:
        raw = base64.b64decode(signature, validate=True)
    except ValueError:
        return False
    with tempfile.TemporaryDirectory(prefix="swarm-verify-") as scratch:
        scratch = Path(scratch)
        (scratch / "message").write_bytes(encode([FORMAT, value]))
        (scratch / "signature").write_bytes(raw)
        (scratch / "public.pem").write_bytes(key)
        result = run_openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", scratch / "public.pem",
                             "-in", scratch / "message", "-sigfile", scratch / "signature")
        return result.returncode == 0


class Trust:
    def __init__(self, path, anchor, release, pin):
        self.path, self.anchor, self.release = path, anchor, release
        self.pin = pin
        self.files = {file: hashlib.sha256(read_local(file, 65536)).digest()
                      for file in (path, Path(str(path) + ".sig"), anchor)}
        self.signature = hashlib.sha256(read_local(release / "release.sha256.sig", 8192)).digest()
        root_key = read_local(anchor, 16384)
        root_info = run_openssl("pkey", "-pubin", "-text_pub", "-noout", input_data=root_key)
        require(root_info.stdout.startswith(SIGNED_TYPE.encode()), "Expected an ML-DSA-65 enrollment key.")
        value = json.loads(read_local(path, 65536))
        signature = read_local(Path(str(path) + ".sig"), 8192).decode("ascii").strip()
        require(verify(root_key, value, signature), "Invalid swarm enrollment signature.")
        require(isinstance(value, dict) and set(value) == {"initial", "release", "peers"}
                and hex_digest(value["release"]) and hex_digest(value["initial"]), "Invalid swarm enrollment.")
        # The deployment pin moves with a signed release. The old enrollment bytes
        # remain the realm ID so upgrades retain encrypted state and signed history.
        self.realm = digest(value)
        self.initial = value["initial"]
        self.peers = value["peers"]
        require(isinstance(self.peers, dict) and len(self.peers) == 4, "A swarm needs four enrolled peers.")
        self.names = sorted(self.peers)
        self.keys = {}
        endpoints = set()
        subjects = set()
        signer = run_openssl("pkey", "-pubin", "-pubout", input_data=root_key).stdout
        for name, peer in self.peers.items():
            require(identifier(name) and isinstance(peer, dict)
                    and set(peer) == {"ip", "port", "certificate", "factor"}
                    and peer["factor"] in (0, 1) and type(peer["factor"]) is int,
                    "Invalid enrolled peer.")
            endpoints.add(private_endpoint(peer["ip"], peer["port"])[0])
            pem = peer["certificate"]
            require(isinstance(pem, str) and len(pem) < 15000
                    and pem.count("-----BEGIN CERTIFICATE-----") == 1
                    and pem.count("-----END CERTIFICATE-----") == 1, "Expected one pinned leaf.")
            key = run_openssl("x509", "-pubkey", "-noout", input_data=pem.encode())
            info = run_openssl("pkey", "-pubin", "-text_pub", "-noout", input_data=key.stdout)
            subject = run_openssl("x509", "-subject", "-nameopt", "RFC2253", "-noout", input_data=pem.encode())
            require(key.returncode == 0 and subject.returncode == 0 and key.stdout != signer
                    and info.stdout.startswith(SIGNED_TYPE.encode()),
                    "The enrolled certificate must contain an ML-DSA-65 public key.")
            self.keys[name] = key.stdout
            subjects.add(subject.stdout)
        require(len(endpoints) == len(subjects) == len(set(self.keys.values())) == 4
                and sorted(peer["factor"] for peer in self.peers.values()) == [0, 0, 1, 1],
                "A swarm needs distinct peer IPs, keys and subjects, and two verifiers per factor.")
        self.check()

    def check(self):
        manifest = read_local(self.release / "release.sha256", 4096)
        require(hashlib.sha256(manifest).hexdigest() == self.pin
                and hashlib.sha256(read_local(self.release / "release.sha256.sig", 8192)).digest()
                == self.signature, "Release trust material changed.")
        for line in manifest.decode("ascii").splitlines():
            expected, name = line.split("  ", 1)
            require(hashlib.sha256(read_local(self.release / name, 1 << 20)).hexdigest() == expected,
                    "Signed release file changed.")
        for path, expected in self.files.items():
            require(hashlib.sha256(read_local(path, 65536)).digest() == expected,
                    "Swarm enrollment or trust anchor changed.")

    def publisher(self, revision):
        return self.names[(revision - 1) % len(self.names)]

    def certified(self, body, votes, minimum=QUORUM):
        return (isinstance(votes, dict) and minimum <= len(votes) <= len(self.peers)
                and all(peer in self.keys and verify(self.keys[peer], body, signature)
                        for peer, signature in votes.items()))


def validate_directory(state, peers):
    require(isinstance(state, dict) and set(state) == {"accounts", "resources", "delegates"},
            "Invalid directory snapshot.")
    accounts, resources, delegates = (state[key] for key in ("accounts", "resources", "delegates"))
    require(all(isinstance(item, dict) for item in (accounts, resources, delegates))
            and 0 < len(accounts) <= 64 and len(resources) <= 32, "Directory limits exceeded.")
    for user, record in accounts.items():
        require(identifier(user) and isinstance(record, dict) and set(record) == {"active", "groups", "devices"}
                and type(record["active"]) is bool and isinstance(record["groups"], list)
                and len(record["groups"]) <= 16 and all(identifier(group) for group in record["groups"])
                and isinstance(record["devices"], list) and 0 < len(record["devices"]) <= 4
                and all(isinstance(device, str) and device in peers for device in record["devices"]),
                "Invalid account record.")
    for resource, record in resources.items():
        require(identifier(resource) and isinstance(record, dict)
                and set(record) == {"allow", "deny", "sha256"}
                and hex_digest(record["sha256"]), "Invalid resource record.")
        for effect in ("allow", "deny"):
            rules = record[effect]
            require(isinstance(rules, dict) and len(rules) <= 16, "Invalid ACL.")
            for action, principals in rules.items():
                require(identifier(action) and isinstance(principals, list) and len(principals) <= 24
                        and all(isinstance(p, str) and ":" in p and
                                ((p.startswith("user:") and p[5:] in accounts)
                                 or (p.startswith("group:") and identifier(p[6:])))
                                for p in principals), "Invalid ACL principal.")
    for actor, scope in delegates.items():
        require(actor in accounts and isinstance(scope, list)
                and all(isinstance(target, str) and target in accounts and target != actor for target in scope),
                "Invalid management scope.")


def allows(state, user, device, resource, action):
    account = state["accounts"].get(user)
    rules = state["resources"].get(resource)
    if not account or not account["active"] or device not in account["devices"] or not rules:
        return False
    principals = {"user:" + user, *("group:" + group for group in account["groups"])}
    return bool(principals.intersection(rules["allow"].get(action, ()))) and not principals.intersection(
        rules["deny"].get(action, ())
    )


def apply(state, change):
    require(isinstance(change, dict) and set(change) == {"actor", "target", "active"}
            and identifier(change["actor"]) and identifier(change["target"]) and type(change["active"]) is bool,
            "Invalid management operation.")
    actor, target = change["actor"], change["target"]
    require(target in state["delegates"].get(actor, ()) and state["accounts"][actor]["active"],
            "The user lacks authority over that account.")
    return {**state, "accounts": {**state["accounts"], target: {**state["accounts"][target],
                                                                "active": change["active"]}}}


class Vault:
    """One authenticated, encrypted SQLite record with atomic read/modify/write."""

    def __init__(self, node, realm, member, key_path=None):
        self.path = node / "replica.sqlite"
        self.key_path = key_path or node / "replica.key"
        self.key = read_local(self.key_path, 32, private=True)
        require(len(self.key) == 32, "Invalid local encryption key.")
        self.cipher = AESGCM(self.key)
        self.context = encode([FORMAT, realm, member])

    def seal(self, data):
        raw = encode(data)
        require(len(raw) <= MAX_STATE, "Replica storage limit reached.")
        nonce = os.urandom(12)
        return nonce + self.cipher.encrypt(nonce, raw, self.context)

    def open_record(self, db):
        row = db.execute("SELECT ciphertext FROM replica WHERE id = 1 AND length(ciphertext) BETWEEN ? AND ?",
                         (29, MAX_STATE + 28)).fetchone()
        require(row is not None, "Invalid encrypted replica length.")
        blob = row[0]
        try:
            return json.loads(self.cipher.decrypt(blob[:12], blob[12:], self.context))
        except (InvalidTag, TypeError, ValueError) as error:
            raise IntegrityError("Encrypted replica authentication failed.") from error

    def initialize(self, snapshot, seeds, initial):
        descriptor = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        os.close(descriptor)
        data = {"state": snapshot, "head": initial, "history": [], "vote": None, "pending": None,
                "seeds": seeds, "redeemed": {}, "clients": {}}
        with closing(sqlite3.connect(self.path)) as database, database:
            database.execute("CREATE TABLE replica (id INTEGER PRIMARY KEY CHECK (id = 1), ciphertext BLOB NOT NULL)")
            database.execute("INSERT INTO replica VALUES (1, ?)", (self.seal(data),))

    @contextmanager
    def transaction(self, write=False):
        require(hmac.compare_digest(read_local(self.key_path, 32, private=True), self.key), "Replica key changed.")
        info = self.path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_mode & 0o077 == 0,
                "Unsafe replica file or permissions.")
        try:
            with closing(sqlite3.connect(self.path.resolve().as_uri() + "?mode=rw", uri=True, timeout=4)) as db:
                db.execute("PRAGMA trusted_schema=OFF")
                db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                data = self.open_record(db)
                before = digest(data) if write else None
                yield data
                if write and digest(data) != before:
                    db.execute("UPDATE replica SET ciphertext = ? WHERE id = 1", (self.seal(data),))
                db.commit()
        except sqlite3.DatabaseError as error:
            if (getattr(error, "sqlite_errorcode", 0) & 0xff) in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                raise BusyReplica("Replica is temporarily busy.") from error
            raise IntegrityError("Encrypted replica database failed.") from error

    def backup(self, output):
        """Publish a validated encrypted SQLite snapshot without exporting its key."""
        deadline = time.monotonic() + 30

        def progress(status, remaining, total):
            if time.monotonic() >= deadline:
                raise BusyReplica("Timed out waiting for a stable encrypted snapshot.")

        try:
            with tempfile.TemporaryDirectory(prefix=".swarm-backup-", dir=output.parent) as scratch:
                snapshot = Path(scratch) / "replica.sqlite"
                with closing(sqlite3.connect(self.path.absolute().as_uri() + "?mode=ro", uri=True)) as source:
                    with closing(sqlite3.connect(snapshot)) as backup:
                        source.backup(backup, pages=64, progress=progress, sleep=0.05)
                        backup.execute("PRAGMA trusted_schema=OFF")
                        self.open_record(backup)
                snapshot.chmod(0o600)
                with snapshot.open("rb") as file:
                    os.fsync(file.fileno())
                os.link(snapshot, output)
                fd = os.open(output.parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
        except sqlite3.DatabaseError as error:
            raise IntegrityError("Encrypted backup could not be verified.") from error


def make_peer(node, ip, port, factor, key_path=None):
    private_endpoint(ip, port)
    node.mkdir(mode=0o700)
    key, certificate = node / "tls-key.pem", node / "tls-cert.pem"
    result = run_openssl("req", "-new", "-x509", "-newkey", "ML-DSA-65", "-noenc", "-subj",
                         "/CN=Private swarm " + secrets.token_hex(16), "-days", "90", "-addext",
                         "basicConstraints=critical,CA:FALSE", "-addext", "keyUsage=critical,digitalSignature",
                         "-keyout", key, "-out", certificate)
    require(result.returncode == 0, "Peer key generation failed.")
    key.chmod(0o600)
    record = {"ip": ip, "port": port, "factor": factor, "certificate": certificate.read_text()}
    private_write(node / "peer.json", encode(record))
    private_write(key_path or node / "replica.key", os.urandom(32))


def install_replica(vault, trust, packet):
    require(isinstance(packet, dict) and set(packet) == {"directory", "seeds"}, "Invalid installation packet.")
    state, seeds = packet["directory"], packet["seeds"]
    validate_directory(state, trust.peers)
    require(digest(state) == trust.initial, "Directory genesis does not match the enrolled swarm.")
    require(isinstance(seeds, dict) and set(seeds) == set(state["accounts"])
            and all(isinstance(value, str) and re.fullmatch(r"[A-Z2-7]{32}", value) for value in seeds.values()),
            "Supply one 160-bit authenticator seed per account for this peer's assigned factor.")
    vault.initialize(state, seeds, trust.initial)
