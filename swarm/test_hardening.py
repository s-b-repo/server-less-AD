"""Regression coverage for trust, delegated consent and local secret isolation."""

from contextlib import closing
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from directory import IntegrityError

HERE = Path(__file__).resolve().parent


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


model = load("swarm_model", "model.py")
node_module = load("swarm_node", "node.py")


class TestTrust:
    peer_names = ("pc1", "pc2", "pc3", "pc4")
    peers = dict.fromkeys(peer_names)
    realm = "a" * 64
    initial = "b" * 64
    certified = model.Trust.certified

    def publisher(self, revision):
        return self.peer_names[(revision - 1) % 4]


class HardeningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys_dir = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.keys_dir.cleanup)
        cls.keys = {peer: Path(cls.keys_dir.name, peer) for peer in TestTrust.peer_names}
        for file in cls.keys.values():
            model.run_openssl("genpkey", "-algorithm", "ML-DSA-65", "-out", file).check_returncode()
        cls.trust = TestTrust()
        cls.trust.keys = {peer: model.run_openssl("pkey", "-in", key, "-pubout").stdout
                          for peer, key in cls.keys.items()}

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        key = self.root / "state-key"
        key.write_bytes(os.urandom(32))
        key.chmod(0o600)
        self.vault = model.Vault(self.root, self.trust.realm, "pc2", key)
        self.initial = {
            "accounts": {name: {"active": True, "groups": [], "devices": list(self.trust.peers)}
                         for name in ("alice", "bob", "manager")},
            "resources": {},
            "delegates": {"manager": ["alice", "bob"]},
        }
        self.vault.initialize(self.initial, dict.fromkeys(self.initial["accounts"], "A" * 32), self.trust.initial)
        self.peer = node_module.Node.__new__(node_module.Node)
        self.peer.trust, self.peer.vault, self.peer.key = self.trust, self.vault, self.keys["pc2"]
        self.peer.member = "pc2"
        self.peer.publisher_lock = threading.Lock()
        self.body = {"kind": "directory-change", "realm": self.trust.realm, "head": self.trust.initial,
                     "revision": 1, "publisher": "pc1",
                     "change": {"actor": "manager", "target": "alice", "active": False}}
        self.actor = {"kind": "sign-in", "realm": self.trust.realm, "head": self.trust.initial, "revision": 0,
                      "user": "manager", "device": "pc3", "step": 10, "challenge": secrets.token_hex(32)}

    def votes(self, body, *members):
        return {member: model.sign(self.keys[member], body) for member in members}

    def ticket(self):
        return {"body": self.actor, "votes": self.votes(self.actor, "pc1", "pc3", "pc4")}

    def test_management_vote_requires_origin_proof_for_exact_target(self):
        ticket = self.ticket()
        intent = model.sign(self.keys["pc3"], self.peer.intent(self.body, self.actor))
        changed = {**self.body, "change": {**self.body["change"], "target": "bob"}}
        with patch("swarm_node.time.time", return_value=10 * model.STEP):
            self.assertFalse(self.peer.vote_update("pc1", {"body": self.body, "ticket": ticket})["ok"])
            self.assertFalse(self.peer.vote_update("pc1", {"body": changed, "ticket": ticket, "intent": intent})["ok"])
            self.assertTrue(self.peer.vote_update("pc1", {"body": self.body, "ticket": ticket, "intent": intent})["ok"])

    def test_expired_proposal_can_resume_only_with_two_matching_witnesses(self):
        proof = self.votes(self.body, "pc1", "pc4")
        with patch("swarm_node.time.time", return_value=(10 + model.SESSION_STEPS) * model.STEP):
            self.assertFalse(self.peer.vote_update("pc1", {"body": self.body, "ticket": self.ticket()})["ok"])
            self.assertFalse(self.peer.vote_update("pc1", {"body": self.body, "witness": {"pc1": proof["pc1"]}})["ok"])
            self.assertTrue(self.peer.vote_update("pc1", {"body": self.body, "witness": proof})["ok"])
            other = {**self.body, "change": {**self.body["change"], "target": "bob"}}
            self.assertFalse(self.peer.vote_update("pc1", {"body": other, "witness": proof})["ok"])

    def test_cooldown_survives_new_totp_windows(self):
        actor = {**self.actor, "user": "alice", "device": "pc2"}
        for window in (10, 11, 12):
            actor["step"] = window
            correct = model.base64.b32decode("A" * 32)
            value = node_module.totp(correct, window)
            wrong = f"{(int(value) + 1) % 100_000_000:08d}"
            with patch("swarm_node.time.time", return_value=window * model.STEP):
                for _ in range(3):
                    self.assertFalse(self.peer.vote_signin("pc2", actor, wrong)["ok"])
        window = 13
        actor["step"] = window
        with patch("swarm_node.time.time", return_value=window * model.STEP):
            self.assertFalse(self.peer.vote_signin("pc2", actor, node_module.totp(correct, window))["ok"])
        window = 12 + node_module.COOLDOWN_STEPS
        actor["step"] = window
        with patch("swarm_node.time.time", return_value=window * model.STEP):
            self.assertTrue(self.peer.vote_signin("pc2", actor, node_module.totp(correct, window))["ok"])

    def test_sessions_are_scoped_to_local_uid(self):
        ticket = self.ticket()
        with self.vault.transaction(write=True) as data:
            data["clients"]["1201:manager"] = ticket
        self.assertEqual(self.peer.ticket("manager", 1201), ticket)
        self.assertIsNone(self.peer.ticket("manager", 1202))
        self.peer.logout("manager", 1202)
        self.assertEqual(self.peer.ticket("manager", 1201), ticket)
        self.peer.logout("manager", 1201)
        self.assertIsNone(self.peer.ticket("manager", 1201))

    def test_busy_replica_is_retryable(self):
        connect = sqlite3.connect
        with closing(connect(self.vault.path)) as held:
            held.execute("BEGIN EXCLUSIVE")
            def immediate(*args, **kwargs):
                return connect(*args, **{**kwargs, "timeout": 0})
            with patch("swarm_model.sqlite3.connect", side_effect=immediate):
                with self.assertRaises(model.BusyReplica):
                    with self.vault.transaction():
                        pass
        with self.vault.transaction() as data:
            self.assertEqual(data["state"], self.initial)

    def test_backup_is_private_and_matches_snapshot(self):
        backup = self.root / "backup.sqlite"
        self.vault.backup(backup)
        with self.vault.transaction(write=True) as data:
            data["state"]["accounts"]["alice"]["active"] = False
        self.assertEqual(stat.S_IMODE(backup.stat().st_mode), 0o600)
        self.assertNotIn(b"alice", backup.read_bytes())
        with closing(sqlite3.connect(backup)) as connection:
            self.assertEqual(self.vault.open_record(connection)["state"], self.initial)
        with self.assertRaises(FileExistsError):
            self.vault.backup(backup)

    def test_untrusted_file_types_are_rejected(self):
        link, pipe = self.root / "link", self.root / "pipe"
        link.symlink_to(self.vault.key_path)
        os.mkfifo(pipe)
        with self.assertRaises(OSError):
            model.read_local(link, 32, private=True)
        with self.assertRaises(IntegrityError):
            model.read_local(pipe, 32, private=True)

    def test_enrollment_rejects_distinct_certificates_with_the_same_key(self):
        release = self.root / "release"
        release.mkdir()
        manifest = release / "release.sha256"
        manifest.write_bytes(b"")
        sign_key = self.root / "enrollment-key"
        model.run_openssl("genpkey", "-algorithm", "ML-DSA-65", "-out", sign_key).check_returncode()
        proof = model.run_openssl("pkey", "-in", sign_key, "-pubout").stdout
        anchor = self.root / "anchor"
        anchor.write_bytes(proof)
        stamp = model.hashlib.sha256(manifest.read_bytes()).hexdigest()
        (release / "release.sha256.sig").write_bytes(b"unused by authorization of this fixture")
        peers = {}
        for index, member in enumerate(self.trust.peers):
            key = self.keys["pc1"] if member == "pc2" else self.keys[member]
            cert = model.run_openssl("req", "-new", "-x509", "-key", key,
                                     "-subj", "/CN=" + member, "-days", "1")
            cert.check_returncode()
            peers[member] = {"ip": f"10.22.0.{index + 1}", "port": 19481,
                             "certificate": cert.stdout.decode(), "factor": index // 2}
        enrollment = {"initial": self.trust.initial, "release": stamp, "peers": peers}
        manifest = self.root / "enrollment.json"
        manifest.write_text(json.dumps(enrollment))
        manifest.with_suffix(".json.sig").write_text(model.sign(sign_key, enrollment))
        with self.assertRaisesRegex(IntegrityError, "distinct peer IPs, keys and subjects"):
            model.Trust(manifest, anchor, release, stamp)

    def test_launcher_rejects_modified_tls_config(self):
        release = self.root / "release"
        release.mkdir()
        files = ("ad_ldap.py", "directory.py", "transport.py", "tls.cnf", "cli.py", "model.py", "node.py")
        for name in files:
            source = HERE / name
            shutil.copyfile(source if source.exists() else HERE.parent / name, release / name)
        manifest = release / "release.sha256"
        manifest.write_text("".join(f"{model.hashlib.sha256((release / name).read_bytes()).hexdigest()}  {name}\n"
                                    for name in files))
        model.run_openssl("pkeyutl", "-sign", "-rawin", "-inkey", self.keys["pc1"], "-in", manifest,
                          "-out", release / "release.sha256.sig").check_returncode()
        anchor = self.root / "anchor"
        anchor.write_bytes(self.trust.keys["pc1"])
        command = [HERE / "launch", release, anchor, model.hashlib.sha256(manifest.read_bytes()).hexdigest(), "--help"]
        good = subprocess.run(command, capture_output=True, timeout=10)
        self.assertEqual(good.returncode, 0, good.stderr)
        (release / "tls.cnf").write_text("deliberately invalid TLS configuration")
        bad = subprocess.run(command, capture_output=True, timeout=10)
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn(b"Swarm integrity check failed", bad.stderr)


if __name__ == "__main__":
    unittest.main()
