"""Signed directory policy, double-TOTP, and transactional peer state."""

import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import tempfile
import time
from contextlib import closing, contextmanager

from ad_ldap import DNS_NAME, SID, valid_dn
from transport import peer_id, private_endpoint

STEP = 30
SESSION_SECONDS = 300
ENROLL_SECONDS = 900
MAX_POLICY_SECONDS = 86400
DENIED = {"ok": False, "error": "Access denied."}
AUTH_FAILED = {"ok": False, "error": "Both codes are required. Restart sign-in with fresh codes."}


class IntegrityError(Exception):
    pass


def encode(data):
    return json.dumps(data, separators=(",", ":"), sort_keys=True).encode("ascii")


def identifier(value):
    return isinstance(value, str) and re.fullmatch(r"[a-z][a-z0-9_-]{0,47}", value) is not None


def token_valid(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_-]{43}", value) is not None


def require(condition, message):
    if not condition:
        raise IntegrityError(message)


def read_bounded(path, limit):
    with path.open("rb") as file:
        payload = file.read(limit + 1)
    require(len(payload) <= limit, "File exceeds its size limit.")
    return payload


def private_read(path, limit):
    stat = path.stat()
    require(stat.st_uid == os.getuid() and stat.st_mode & 0o077 == 0, "Unsafe private file permissions.")
    return read_bounded(path, limit)


def private_write(path, payload):
    with tempfile.NamedTemporaryFile(dir=path.parent) as temp:
        path_with_payload = Path(temp.name)
        temp.write(payload)
        temp.flush()
        os.fsync(temp.fileno())
        os.link(path_with_payload, path)  # Refuse to overwrite a private key.


def public_key_signature(anchor, payload, signature):
    with tempfile.TemporaryDirectory() as directory:
        message = Path(directory, "message")
        proof = Path(directory, "signature")
        message.write_bytes(payload)
        proof.write_bytes(signature)
        result = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", str(anchor),
             "-in", str(message), "-sigfile", str(proof)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False, timeout=10,
        )
    return result.returncode == 0


class Policy:
    def __init__(self, raw, now=None):
        self.stamp = hashlib.sha256(raw).hexdigest()
        self.raw = raw
        data = json.loads(raw)
        fields = {"revision", "expires", "peers", "users", "resources"}
        require(isinstance(data, dict) and set(data) in (fields, fields | {"ad"}),
                "Invalid policy fields.")
        self.ad = data.get("ad")
        if "ad" in data:
            require(isinstance(self.ad, dict)
                    and set(self.ad) == {"host", "bind_dn", "people_dn", "ca_sha256", "group_sids"},
                    "Invalid live AD configuration.")
            require(isinstance(self.ad["host"], str) and len(self.ad["host"]) <= 253
                    and DNS_NAME.fullmatch(self.ad["host"])
                    and valid_dn(self.ad["bind_dn"]) and valid_dn(self.ad["people_dn"])
                    and isinstance(self.ad["ca_sha256"], str) and re.fullmatch(r"[0-9a-f]{64}", self.ad["ca_sha256"]),
                    "Live AD requires a DC DNS name, scoped LDAP DNs and a signed CA bundle hash.")
            groups = self.ad["group_sids"]
            require(isinstance(groups, dict) and 0 < len(groups) <= 64 and all(
                identifier(name) and isinstance(sid, str) and SID.fullmatch(sid) for name, sid in groups.items()
            ), "Live AD requires a signed alias-to-group SID map.")
        self.revision, self.expires = data["revision"], data["expires"]
        self.peers, self.users, self.resources = data["peers"], data["users"], data["resources"]
        now = int(time.time()) if now is None else now
        require(type(self.revision) is int and 1 <= self.revision < 2**63, "Invalid policy revision.")
        require(type(self.expires) is int and now < self.expires <= now + MAX_POLICY_SECONDS,
                "Policy expired or exceeds its permitted lifetime.")
        require(all(isinstance(item, dict) for item in (self.peers, self.users, self.resources)),
                "Invalid policy collections.")
        require(0 < len(self.peers) <= 64 and len(self.users) <= 256 and len(self.resources) <= 256,
                "Invalid policy collection size.")
        endpoints = set()
        for peer, record in self.peers.items():
            require(isinstance(record, dict) and set(record) == {"ip", "port", "certificate"},
                    "Invalid peer record.")
            endpoint = private_endpoint(record["ip"], record["port"])
            require(endpoint not in endpoints, "Each peer requires a unique private endpoint.")
            endpoints.add(endpoint)
            certificate = record["certificate"]
            require(isinstance(certificate, str) and len(certificate) < 16000
                    and certificate.count("-----BEGIN CERTIFICATE-----") == 1
                    and certificate.count("-----END CERTIFICATE-----") == 1,
                    "Each peer requires one leaf certificate.")
            require(peer_id(certificate) == peer, "Peer ID does not match the certificate fingerprint.")
        for user, record in self.users.items():
            fields = {"verifier", "devices", "groups"}
            require(identifier(user) and isinstance(record, dict) and set(record) in (
                fields, fields | {"ad_sid"}, fields | {"ad_sid", "ad_dn"},
            ),
                    "Invalid user record.")
            if "ad_sid" in record:
                require(isinstance(record["ad_sid"], str) and SID.fullmatch(record["ad_sid"]),
                        "Invalid AD user SID.")
            if self.ad:
                require("ad_sid" in record and valid_dn(record.get("ad_dn"))
                        and record["ad_dn"].casefold().endswith("," + self.ad["people_dn"].casefold()),
                        "Live AD users must have an immutable SID and a DN under the signed People OU.")
            require(isinstance(record["verifier"], str) and record["verifier"] in self.peers,
                    "Unknown identity verifier.")
            devices, groups = record["devices"], record["groups"]
            require(isinstance(devices, list) and 0 < len(devices) <= 8
                    and all(isinstance(device, str) and device in self.peers for device in devices),
                    "Unknown or missing enrolled device.")
            require(isinstance(groups, list) and len(groups) <= 32 and all(map(identifier, groups)),
                    "Invalid group list.")
        for name, resource in self.resources.items():
            require(identifier(name) and isinstance(resource, dict)
                    and set(resource) <= {"owner", "allow", "deny", "sha256"}
                    and {"owner", "allow", "deny"} <= set(resource), "Invalid resource fields.")
            require(isinstance(resource["owner"], str) and resource["owner"] in self.peers,
                    "Unknown resource owner.")
            for effect in ("allow", "deny"):
                rules = resource[effect]
                require(isinstance(rules, dict) and len(rules) <= 32, "Invalid ACL rules.")
                for action, subjects in rules.items():
                    require(identifier(action) and isinstance(subjects, list) and len(subjects) <= 64,
                            "Invalid ACL action or subject list.")
                    for subject in subjects:
                        require(isinstance(subject, str) and ":" in subject, "Invalid ACL principal.")
                        kind, value = subject.split(":", 1)
                        require(
                            (kind == "sid" and SID.fullmatch(value))
                            or (identifier(value) and (
                                (kind == "group" and (not self.ad or value in self.ad["group_sids"]))
                                or (kind == "user" and not self.ad and not self.users.get(value, {}).get("ad_sid"))
                            )),
                            "Use a valid ACL principal and map AD groups by SID.",
                        )
            if "sha256" in resource:
                require(isinstance(resource["sha256"], str)
                        and re.fullmatch(r"[0-9a-f]{64}", resource["sha256"]), "Invalid resource digest.")

    def allows(self, user, device, resource, action, groups=None):
        account = self.users.get(user)
        rules = self.resources.get(resource)
        if not account or not rules or device not in account["devices"]:
            return False
        if self.ad and groups is None:
            return False
        individual = "sid:" + account["ad_sid"] if "ad_sid" in account else "user:" + user
        principals = {individual, *("group:" + group for group in (
            account["groups"] if groups is None else groups
        ))}
        return (
            not principals.intersection(rules["deny"].get(action, ()))
            and bool(principals.intersection(rules["allow"].get(action, ())))
        )


class Guard:
    def __init__(self, release, pin, anchor, policy_path):
        self.release, self.pin, self.anchor = release, pin, anchor
        self.anchor_hash = hashlib.sha256(read_bounded(anchor, 16384)).digest()
        self.release_signature_hash = hashlib.sha256(read_bounded(release / "release.sha256.sig", 8192)).digest()
        self.policy_path = policy_path
        self.signature_path = Path(str(policy_path) + ".sig")
        raw = read_bounded(policy_path, 1 << 20)
        signature = read_bounded(self.signature_path, 8192)
        require(public_key_signature(anchor, raw, signature), "Directory policy signature is invalid.")
        self.policy = Policy(raw)
        self.signature_hash = hashlib.sha256(signature).digest()
        self.check()

    def check(self):
        try:
            require(hashlib.sha256(read_bounded(self.anchor, 16384)).digest() == self.anchor_hash,
                    "Trust anchor changed.")
            manifest = read_bounded(self.release / "release.sha256", 2048)
            require(hashlib.sha256(manifest).hexdigest() == self.pin, "Release manifest changed.")
            require(hashlib.sha256(read_bounded(self.release / "release.sha256.sig", 8192)).digest()
                    == self.release_signature_hash, "Release signature changed.")
            for line in manifest.decode("ascii").splitlines():
                expected, name = line.split("  ", 1)
                actual = hashlib.sha256(read_bounded(self.release / name, 1 << 20)).hexdigest()
                require(actual == expected, "Release file changed.")
            require(hashlib.sha256(read_bounded(self.policy_path, 1 << 20)).hexdigest() == self.policy.stamp
                    and hashlib.sha256(read_bounded(self.signature_path, 8192)).digest() == self.signature_hash,
                    "Directory policy changed. Review it and restart the peer.")
            require(time.time() < self.policy.expires, "Directory policy expired.")
        except (OSError, ValueError) as error:
            raise IntegrityError("Integrity files are unavailable or invalid.") from error


class Store:
    def __init__(self, path, key_path, peer):
        self.path = path
        self.key_path = key_path
        self.peer = peer
        self.key = private_read(key_path, 32)
        require(len(self.key) == 32, "Invalid state seal key.")
        self.context = b"private-directory/state/v2\0" + peer.encode() + b"\0"

    def mac(self, payload):
        return hmac.digest(self.key, self.context + payload, "sha384")

    def initialize(self):
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        payload = encode({"revision": 0, "policy": "", "window": -1, "attempts": {}, "replay": {},
                          "accounts": {}, "sessions": {}})
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.execute("CREATE TABLE sealed (id INTEGER PRIMARY KEY CHECK(id = 1), payload BLOB, mac BLOB)")
            connection.execute("INSERT INTO sealed VALUES (1, ?, ?)", (payload, self.mac(payload)))

    @contextmanager
    def transaction(self, write=True):
        require(hmac.compare_digest(private_read(self.key_path, 32), self.key), "State seal key changed.")
        stat = self.path.stat()
        require(stat.st_uid == os.getuid() and stat.st_mode & 0o077 == 0, "Unsafe state database permissions.")
        # mode=rw prevents a missing state database from ever being re-created on access.
        uri = self.path.resolve().as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5)
        try:
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            row = connection.execute("SELECT payload, mac FROM sealed WHERE id = 1").fetchone()
            require(row is not None and isinstance(row[0], bytes) and isinstance(row[1], bytes)
                    and len(row[0]) <= 1 << 20 and hmac.compare_digest(self.mac(row[0]), row[1]),
                    "Local state seal is invalid.")
            state = json.loads(row[0])
            yield state
            if write:
                payload = encode(state)
                connection.execute("UPDATE sealed SET payload = ?, mac = ? WHERE id = 1",
                                   (payload, self.mac(payload)))
            connection.commit()
        except (sqlite3.DatabaseError, OSError) as error:
            raise IntegrityError("Local state failed its database checks.") from error
        finally:
            connection.close()

    def accept(self, policy):
        with self.transaction() as state:
            require(policy.revision > state["revision"]
                    or (policy.revision == state["revision"] and policy.stamp == state["policy"]),
                    "Policy rollback or conflicting revision detected.")
            if policy.revision > state["revision"]:
                state["sessions"] = {}
                state.pop("client_sessions", None)
                state["accounts"] = {
                    user: record for user, record in state["accounts"].items()
                    if policy.users.get(user, {}).get("verifier") == self.peer
                    and policy.users[user].get("ad_sid") == record.get("ad_sid")
                }
            state["revision"] = policy.revision
            state["policy"] = policy.stamp


def totp(seed, window):
    digest = hmac.digest(seed, window.to_bytes(8, "big"), "sha1")
    offset = digest[-1] & 15
    value = int.from_bytes(digest[offset:offset + 4], "big") & 0x7fffffff
    return f"{value % 100_000_000:08d}"


def code_valid(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9]{8}", value) is not None


class Directory:
    def __init__(self, self_id, policy, store, clock=time.time, ad=None):
        self.self_id, self.policy, self.store, self.clock = self_id, policy, store, clock
        self.ad = ad

    def assert_policy(self, state):
        require(state["revision"] == self.policy.revision and state["policy"] == self.policy.stamp,
                "Active policy no longer matches the accepted revision.")

    def confirm_state(self):
        with self.store.transaction(write=False) as state:
            self.assert_policy(state)

    def provision(self, user):
        account = self.policy.users.get(user)
        require(account and account["verifier"] == self.self_id, "This peer is not the user's verifier.")
        seeds = [base64.b32encode(secrets.token_bytes(20)).decode("ascii") for _ in range(2)]
        with self.store.transaction() as state:
            self.assert_policy(state)
            state["accounts"][user] = {
                "seeds": seeds, "status": "pending", "ad_sid": account.get("ad_sid"),
                "expires": int(self.clock()) + ENROLL_SECONDS, "epoch": secrets.token_hex(16),
            }
            state["sessions"].pop(user, None)
        return seeds

    def revoke(self, user, disable=False):
        account = self.policy.users.get(user)
        require(account and account["verifier"] == self.self_id, "This peer is not the user's verifier.")
        with self.store.transaction() as state:
            self.assert_policy(state)
            state["sessions"].pop(user, None)
            if disable:
                state["accounts"].pop(user, None)
            elif user in state["accounts"]:
                state["accounts"][user]["epoch"] = secrets.token_hex(16)

    def authenticate(self, device, user, first, second, activate=False):
        account = self.policy.users.get(user)
        if not account or account["verifier"] != self.self_id or device not in account["devices"]:
            return AUTH_FAILED
        with self.store.transaction() as state:
            self.assert_policy(state)
            now = int(self.clock())
            window = now // STEP
            if window < state["window"]:
                raise IntegrityError("Clock moved behind the last authentication window.")
            if window != state["window"]:
                state.update(window=window, attempts={}, replay={})
            attempts = state["attempts"]
            if attempts.get(device, 0) >= 15 or attempts.get(user, 0) >= 3:
                return {**AUTH_FAILED, "retry_after": STEP - now % STEP}
            attempts[device] = attempts.get(device, 0) + 1
            attempts[user] = attempts.get(user, 0) + 1
            entry = state["accounts"].get(user)
            expected_status = "pending" if activate else "active"
            if not entry or entry["status"] != expected_status or (activate and entry["expires"] <= now):
                return AUTH_FAILED

            replay = state["replay"].setdefault(user, [[], []])
            valid, reused = [], False
            for index, candidate in enumerate((first, second)):
                seed = base64.b32decode(entry["seeds"][index])
                if not code_valid(candidate):
                    valid.append(False)
                    continue
                context = f"replay/{user}/{index}/{window}/{candidate}".encode()
                fingerprint = hmac.digest(self.store.key, context, "sha384").hex()
                if fingerprint in replay[index]:
                    reused = True
                else:
                    replay[index].append(fingerprint)
                valid.append(hmac.compare_digest(totp(seed, window), candidate))

            if reused or not all(valid) or int(self.clock()) // STEP != window:
                return AUTH_FAILED
            proof = (entry.get("epoch"), tuple(entry["seeds"]))
        if self.policy.ad and (self.ad is None or self.ad.groups(user, account) is None):
            return AUTH_FAILED

        with self.store.transaction() as state:
            self.assert_policy(state)
            entry = state["accounts"].get(user)
            granted_at = int(self.clock())
            if (
                not entry or entry["status"] != expected_status or
                (entry.get("epoch"), tuple(entry["seeds"])) != proof or
                granted_at // STEP != window or (activate and entry["expires"] <= granted_at)
            ):
                return AUTH_FAILED
            if activate:
                entry["status"] = "active"
                entry.pop("expires")
                return {"ok": True, "activated": True}
            token = secrets.token_urlsafe(32)
            state["sessions"].setdefault(user, {})[device] = {
                "hash": hashlib.sha384(token.encode()).hexdigest(),
                "expires": granted_at + SESSION_SECONDS, "policy": self.policy.stamp,
            }
            return {"ok": True, "token": token, "expires": granted_at + SESSION_SECONDS}

    def authorized_session(self, user, device, resource, action, token):
        account = self.policy.users.get(user)
        if (
            not account or account["verifier"] != self.self_id or device not in account["devices"]
            or not token_valid(token) or not self.active_session(user, device, token)
        ):
            return False
        if not self.policy.ad:
            return self.policy.allows(user, device, resource, action)
        groups = self.ad.groups(user, account) if self.ad else None
        if groups is None:
            self.logout(user, device, token)
            return False
        if not self.policy.allows(user, device, resource, action, groups):
            return False
        return self.active_session(user, device, token)

    def active_session(self, user, device, token):
        with self.store.transaction(write=False) as state:
            self.assert_policy(state)
            entry = state["accounts"].get(user)
            session = state["sessions"].get(user, {}).get(device)
            now = int(self.clock())
            require(now // STEP >= state["window"], "Clock moved behind the last authentication window.")
            return bool(
                entry and entry["status"] == "active" and session
                and now < session["expires"] and session["policy"] == self.policy.stamp
                and hmac.compare_digest(session["hash"], hashlib.sha384(token.encode()).hexdigest())
            )

    def logout(self, user, device, token):
        if not token_valid(token):
            return False
        with self.store.transaction() as state:
            self.assert_policy(state)
            sessions = state["sessions"].get(user, {})
            session = sessions.get(device)
            if not session or not hmac.compare_digest(session["hash"], hashlib.sha384(token.encode()).hexdigest()):
                return False
            del sessions[device]
        return True
