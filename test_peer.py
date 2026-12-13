"""Regression checks for the password replacement, ACL and trust boundaries."""

import base64
import hashlib
import json
import os
import shutil
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

from ad_ldap import (
    ACCOUNT_DISABLED,
    ACCOUNT_LOCKED,
    SMARTCARD_REQUIRED,
    eligible_groups,
)
from directory import (
    AUTH_FAILED,
    DENIED,
    Directory,
    Guard,
    IntegrityError,
    Policy,
    Store,
    totp,
)
from peer import Peer, initialize
from transport import peer_id, private_endpoint, tls_context, verify_connection

ROOT = Path(__file__).resolve().parent
ASSETS = ("transport.py", "ad_ldap.py", "directory.py", "peer.py", "tls.cnf")


def make_certificate(path):
    cert, key = path / "cert.pem", path / "key.pem"
    subprocess.run(
        ["openssl", "req", "-new", "-x509", "-newkey", "ML-DSA-65", "-noenc",
         "-subj", "/CN=test", "-days", "1", "-keyout", str(key), "-out", str(cert)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True,
    )
    return cert, key


def make_peer(folder, port):
    cert, key = make_certificate(folder)
    record = {"ip": "127.0.0.1", "port": port, "certificate": cert.read_text()}
    return peer_id(record["certificate"]), record, cert, key


class DirectoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.trust_temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.trust_temp.cleanup)
        root = Path(cls.trust_temp.name)
        records = []
        for port, name in enumerate(("verifier", "device", "owner", "other"), 9443):
            folder = root / name
            folder.mkdir()
            record = make_peer(folder, port)
            records.append(record)
            setattr(cls, name, record[0])
        cls.content = b"Test handbook.\n"
        cls.document = {
            "revision": 1, "expires": int(time.time()) + 3600,
            "peers": {record[0]: record[1] for record in records},
            "users": {"alice": {"verifier": cls.verifier, "devices": [cls.device, cls.other],
                                "groups": ["staff"]}},
            "resources": {
                "handbook": {"owner": cls.owner, "allow": {"read": ["group:staff"]},
                             "deny": {"write": ["user:alice"]}, "sha256": hashlib.sha256(cls.content).hexdigest()},
                "restricted": {"owner": cls.owner, "allow": {"read": ["group:staff"]},
                               "deny": {"read": ["user:alice"]}},
            },
        }

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)
        self.policy = Policy(json.dumps(self.document).encode())
        self.now = 1200
        seal = self.path / "seal"
        seal.write_bytes(os.urandom(32))
        seal.chmod(0o600)
        self.store = Store(self.path / "db", seal, self.verifier)
        self.store.initialize()
        self.store.accept(self.policy)
        self.directory = Directory(self.verifier, self.policy, self.store, lambda: self.now)
        self.seeds = self.directory.provision("alice")

    def codes(self):
        return [totp(base64.b32decode(seed), self.now // 30) for seed in self.seeds]

    def login(self, device=None, codes=None, activate=False):
        return self.directory.authenticate(device or self.device, "alice",
                                           *(self.codes() if codes is None else codes), activate=activate)

    def activate(self):
        self.assertTrue(self.login(activate=True)["ok"])
        self.now += 30

    def test_rfc6238_vector_and_enrollment(self):
        self.assertEqual(totp(b"12345678901234567890", 1), "94287082")
        self.assertEqual(self.login(), AUTH_FAILED)
        self.assertEqual(self.login(device=self.owner, activate=True), AUTH_FAILED)
        self.assertTrue(self.login(activate=True)["ok"])
        self.assertEqual(self.login(), AUTH_FAILED)
        self.now += 30
        self.assertTrue(self.login()["ok"])

    def test_failed_attempt_burns_both_and_rate_limit_spans_devices(self):
        self.activate()
        first, second = self.codes()
        wrong = "00000000" if second != "00000000" else "99999999"
        self.assertEqual(self.login(codes=[first, wrong]), AUTH_FAILED)
        self.assertEqual(self.login(device=self.other), AUTH_FAILED)
        self.assertEqual(self.login(codes=[None, second]), AUTH_FAILED)
        self.assertEqual(self.login()["retry_after"], 30)
        self.now += 30
        self.assertTrue(self.login()["ok"])

    def test_simultaneous_replay_has_one_winner(self):
        self.activate()
        with ThreadPoolExecutor(max_workers=2) as workers:
            results = list(workers.map(self.login, (self.device, self.other)))
        self.assertEqual(sum(result["ok"] for result in results), 1)

    def test_session_binding_expiry_and_immediate_revocation(self):
        self.activate()
        token = self.login()["token"]
        check = self.directory.authorized_session
        self.assertTrue(check("alice", self.device, "handbook", "read", token))
        self.assertFalse(check("alice", self.other, "handbook", "read", token))
        self.assertFalse(check("alice", self.device, "restricted", "read", token))
        self.assertFalse(check("alice", self.device, "handbook", "write", token))
        self.directory.revoke("alice")
        self.assertFalse(check("alice", self.device, "handbook", "read", token))
        self.now += 30
        token = self.login()["token"]
        self.now += 300
        self.assertFalse(check("alice", self.device, "handbook", "read", token))

    def test_cross_peer_authorization_checks_owner_and_policy_freshness(self):
        self.activate()
        token = self.login()["token"]
        verifier, owner = Peer.__new__(Peer), Peer.__new__(Peer)
        verifier.self_id, owner.self_id = self.verifier, self.owner
        for peer in (verifier, owner):
            peer.policy = self.policy
            peer.check = self.directory.confirm_state
        verifier.directory = self.directory
        owner.node = self.path
        (self.path / "resources").mkdir()
        (self.path / "resources" / "handbook").write_bytes(self.content)

        def forward(target, request, local):
            self.assertEqual(target, self.verifier)
            return verifier.dispatch(self.owner, {**request, "policy": self.policy.stamp})

        owner.call = forward
        query = {"op": "get", "user": "alice", "resource": "handbook",
                 "token": token, "policy": self.policy.stamp}
        self.assertEqual(base64.b64decode(owner.dispatch(self.device, query)["content"]), self.content)
        self.assertEqual(owner.dispatch(self.other, query), DENIED)
        self.assertEqual(owner.dispatch(self.device, {**query, "policy": "old"}), DENIED)
        self.assertEqual(verifier.dispatch(self.device, {**query, "op": "validate",
                         "action": "read", "device": self.device}), DENIED)
        (self.path / "resources" / "handbook").write_bytes(b"changed")
        with self.assertRaisesRegex(IntegrityError, "resource content changed"):
            owner.dispatch(self.device, query)
        self.directory.revoke("alice")
        self.assertEqual(owner.dispatch(self.device, query), DENIED)

    def test_state_changes_and_policy_rollback_are_detected(self):
        newer = Policy(json.dumps({**self.document, "revision": 2}).encode())
        self.store.accept(newer)
        with self.assertRaisesRegex(IntegrityError, "rollback"):
            self.store.accept(self.policy)
        with closing(sqlite3.connect(self.store.path)) as connection, connection:
            connection.execute("UPDATE sealed SET payload = ? WHERE id = 1", (b"{}",))
        with self.assertRaisesRegex(IntegrityError, "seal is invalid"):
            with self.store.transaction(write=False):
                self.fail("Tampered state was accepted")

    def test_ad_account_recreated_under_same_name_must_reenroll(self):
        self.activate()
        token = self.login()["token"]
        record = self.document["users"]["alice"]
        new_sid = "S-1-5-21-101-102-103-104"
        updated = {
            **self.document, "revision": 2,
            "users": {"alice": {**record, "ad_sid": new_sid}},
            "resources": {
                "handbook": {**self.document["resources"]["handbook"], "deny": {}},
                "restricted": {**self.document["resources"]["restricted"],
                               "allow": {"read": ["sid:S-1-5-21-101-102-103-999"]}, "deny": {}},
            },
        }
        new_policy = Policy(json.dumps(updated).encode())
        self.assertFalse(new_policy.allows("alice", self.device, "restricted", "read"))
        self.store.accept(new_policy)
        directory = Directory(self.verifier, new_policy, self.store, lambda: self.now)
        self.assertFalse(directory.authorized_session("alice", self.device, "handbook", "read", token))
        self.assertEqual(directory.authenticate(self.device, "alice", *self.codes()), AUTH_FAILED)
        with self.store.transaction(write=False) as state:
            self.assertNotIn("alice", state["accounts"])

    def test_live_ad_groups_and_disabled_status_override_enrollment_snapshot(self):
        sid = "S-1-5-21-101-102-103-104"
        people = "OU=People,DC=ad,DC=example,DC=test"
        account = {**self.document["users"]["alice"], "groups": ["staff", "blocked"],
                   "ad_dn": "CN=alice," + people, "ad_sid": sid}
        resource = {**self.document["resources"]["handbook"], "deny": {"read": ["group:blocked"]}}
        document = {
            **self.document, "revision": 2, "users": {"alice": account}, "resources": {"handbook": resource},
            "ad": {
                "host": "dc.ad.example.test", "people_dn": people,
                "bind_dn": "CN=reader,DC=ad,DC=example,DC=test", "ca_sha256": "0" * 64,
                "group_sids": {"staff": "S-1-5-21-101-102-103-1001", "blocked": "S-1-5-21-101-102-103-1002"},
            },
        }
        self.policy = Policy(json.dumps(document).encode())
        self.store.accept(self.policy)
        adapter = SimpleNamespace(groups=lambda user, record: set())
        self.directory = Directory(self.verifier, self.policy, self.store, lambda: self.now, ad=adapter)
        self.seeds = self.directory.provision("alice")
        self.activate()
        adapter.groups = lambda user, record: None
        self.assertEqual(self.login(), AUTH_FAILED)
        adapter.groups = lambda user, record: {"staff"}
        self.assertEqual(self.login(), AUTH_FAILED)
        self.now += 30
        token = self.login()["token"]

        def allowed():
            return self.directory.authorized_session("alice", self.device, "handbook", "read", token)

        self.assertTrue(allowed())
        adapter.groups = lambda user, record: {"staff", "blocked"}
        self.assertFalse(allowed())

        def revoke_while_checking(user, record):
            self.directory.revoke(user)
            return {"staff"}

        adapter.groups = revoke_while_checking
        self.assertFalse(allowed())
        self.now += 30
        adapter.groups = lambda user, record: {"staff"}
        token = self.login()["token"]
        adapter.groups = lambda user, record: None
        self.assertFalse(allowed())
        adapter.groups = lambda user, record: {"staff"}
        self.assertFalse(allowed())

    def test_release_and_policy_tamper_are_rejected(self):
        for source in ASSETS:
            shutil.copyfile(ROOT / source, self.path / source)
        manifest = "".join(
            f"{hashlib.sha256((self.path / name).read_bytes()).hexdigest()}  {name}\n" for name in ASSETS
        ).encode()
        manifest_path = self.path / "release.sha256"
        signature_path = self.path / "release.sha256.sig"
        manifest_path.write_bytes(manifest)
        pin = hashlib.sha256(manifest).hexdigest()
        secret, public = self.path / "root-private.pem", self.path / "root-public.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ML-DSA-65", "-out", str(secret)], check=True)
        subprocess.run(["openssl", "pkey", "-in", str(secret), "-pubout", "-out", str(public)], check=True)

        def sign(message, signature):
            subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(secret),
                            "-in", str(message), "-out", str(signature)], check=True)

        sign(manifest_path, signature_path)
        policy_file = self.path / "policy.json"
        policy_file.write_bytes(self.policy.raw)
        sign(policy_file, self.path / "policy.json.sig")
        guard = Guard(self.path, pin, public, policy_file)
        command = [str(ROOT / "launch"), str(self.path), str(public), pin, "--help"]
        self.assertEqual(subprocess.run(command, capture_output=True).returncode, 0)
        policy_file.write_bytes(self.policy.raw + b" ")
        with self.assertRaisesRegex(IntegrityError, "policy changed"):
            guard.check()
        peer_source = self.path / "peer.py"
        peer_source.write_bytes(peer_source.read_bytes() + b"# unauthorized edit\n")
        self.assertNotEqual(subprocess.run(command, capture_output=True).returncode, 0)
        with self.assertRaisesRegex(IntegrityError, "Release file changed"):
            guard.check()


class TransportTests(unittest.TestCase):
    def test_only_private_ip_literals_are_valid_endpoints(self):
        self.assertEqual(private_endpoint("10.12.1.3", 9443), ("10.12.1.3", 9443))
        self.assertEqual(private_endpoint("fd25::1", 9443), ("fd25::1", 9443))
        for invalid in ("0.0.0.0", "8.8.8.8", "localhost", "2001:4860:4860::8888", "ff02::1"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                private_endpoint(invalid, 9443)

    def test_real_pq_tls_and_downgrade_rejection(self):
        environment = {**os.environ, "OPENSSL_CONF": str(ROOT / "tls.cnf")}
        result = subprocess.run([sys.executable, "-B", __file__, "tls-probe"], env=environment,
                                text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


class ActiveDirectoryTests(unittest.TestCase):
    def test_binary_sid_live_eligibility_and_complete_group_sets(self):
        user_sid = "S-1-5-21-101-102-103-104"
        group_sid = "S-1-5-21-101-102-103-1001"
        mapping = {"staff": group_sid, "other": "S-1-5-21-101-102-103-1002"}

        def binary_sid(rid):
            encoded = b"\x01\x05" + (5).to_bytes(6, "big") + b"".join(
                subauthority.to_bytes(4, "little") for subauthority in (21, 101, 102, 103, rid)
            )
            return base64.b64encode(encoded).decode()

        def response(control=SMARTCARD_REQUIRED, computed=0, expires=0, group="tokenGroups"):
            return (
                f"dn: CN=alice,OU=People,DC=ad,DC=example,DC=test\n"
                f"objectSid:: {binary_sid(104)}\nuserAccountControl: {control}\n"
                f"msDS-User-Account-Control-Computed: {computed}\naccountExpires: {expires}\n"
                f"{group}:: {binary_sid(1001)}\n\n"
            ).encode()

        self.assertEqual(eligible_groups(response(), user_sid, mapping, 1200), {"staff"})
        for rejected in (
            response(control=SMARTCARD_REQUIRED | ACCOUNT_DISABLED), response(control=0),
            response(computed=ACCOUNT_LOCKED), response(expires=116444736000000001),
        ):
            self.assertIsNone(eligible_groups(rejected, user_sid, mapping, 1200))
        self.assertIsNone(eligible_groups(response(), group_sid, mapping, 1200))
        with self.assertRaises(ValueError):
            eligible_groups(response(group="tokenGroups;range=0-1499"), user_sid, mapping, 1200)


def tls_probe():
    def handshake(client_context, server_context):
        si, so, ci, co = [ssl.MemoryBIO() for _ in range(4)]
        server = server_context.wrap_bio(si, so, server_side=True)
        client = client_context.wrap_bio(ci, co)
        for _ in range(8):
            finished = 0
            for connection, incoming, outgoing in ((client, si, co), (server, ci, so)):
                try:
                    connection.do_handshake()
                except ssl.SSLWantReadError:
                    pass
                else:
                    finished += 1
                incoming.write(outgoing.read())
            if finished == 2:
                return client, server
        raise AssertionError("Handshake never completed")

    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        peers = [root / name for name in ("client", "server", "other")]
        for port, path in enumerate(peers, 9443):
            initialize(SimpleNamespace(node=path, state_key=None, ip="127.0.0.1", port=port))
        client_cert, server_cert, other_cert = [path / "tls-cert.pem" for path in peers]
        client_key, server_key = [path / "tls-key.pem" for path in peers[:2]]
        client_pem, server_pem = client_cert.read_text(), server_cert.read_text()
        known_peers = [other_cert.read_text(), server_pem, client_pem]
        client_ctx = tls_context(client_cert, client_key, known_peers, server=False)
        server_ctx = tls_context(server_cert, server_key, known_peers, server=True)
        client, server = handshake(client_ctx, server_ctx)
        verify_connection(client, server_pem)
        verify_connection(server, client_pem)
        with unittest.TestCase().assertRaises(ssl.SSLError):
            verify_connection(server, server_pem)
        client_ctx.set_ecdh_curve("prime256v1")
        with unittest.TestCase().assertRaises(ssl.SSLError):
            handshake(client_ctx, server_ctx)
        server_ctx.set_ecdh_curve("prime256v1")
        with unittest.TestCase().assertRaisesRegex(ssl.SSLError, "Hybrid TLS"):
            handshake(client_ctx, server_ctx)


if __name__ == "__main__":
    if sys.argv[1:] == ["tls-probe"]:
        tls_probe()
    else:
        unittest.main()
