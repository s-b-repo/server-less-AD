"""Symmetric swarm peer with quorum sign-in and replicated directory mutations."""

import base64
import hashlib
import hmac
import logging
import os
import secrets
import socket
import stat
import struct
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from swarm_model import (
    MAX_HISTORY,
    QUORUM,
    SESSION_STEPS,
    STEP,
    BusyReplica,
    Vault,
    allows,
    apply,
    digest,
    hex_digest,
    read_local,
    sign,
    verify,
)

from directory import (
    AUTH_FAILED,
    DENIED,
    IntegrityError,
    code_valid,
    identifier,
    require,
    totp,
)
from transport import (
    listen_peer,
    peer_id,
    read_frame,
    tls_context,
    verify_connection,
    write_frame,
)

LOGGER = logging.getLogger("private-swarm")
RPC_ERRORS = (OSError, EOFError, ValueError, IntegrityError, subprocess.SubprocessError)
MAX_RESOURCE = 32768
FAILURE_LIMIT = 9
COOLDOWN_STEPS = 10
LOOKUP_FAILED = {"ok": False, "error": "A current healthy quorum is required."}


def local_uid(stream):
    credentials = stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    return struct.unpack("3i", credentials)[1]


class Node:
    def __init__(self, path, trust, member, state_key=None):
        self.path, self.trust, self.member = path, trust, member
        info = path.lstat()
        require(not path.is_symlink() and path.is_dir() and info.st_uid == os.getuid() and info.st_mode & 0o077 == 0,
                "Unsafe peer directory permissions.")
        require(member in trust.peers, "Unknown swarm member.")
        self.record = trust.peers[member]
        self.key = path / "tls-key.pem"
        self.cert = path / "tls-cert.pem"
        self.identity = {self.key: read_local(self.key, 16384, private=True), self.cert: read_local(self.cert, 16384)}
        require(self.identity[self.cert].decode() == self.record["certificate"], "Local certificate is not enrolled.")
        self.addresses = {peer_id(peer["certificate"]): name for name, peer in trust.peers.items()}
        self.sources = {peer["ip"]: threading.BoundedSemaphore(4) for peer in trust.peers.values()}
        self.vault = Vault(path, trust.realm, member, state_key)
        self.quarantine = threading.Event()
        self.maintenance = threading.Lock()
        self.publisher_lock = threading.Lock()
        self.verdicts = {}
        self.client_tls = None
        self.server_tls = None

    def configure_tls(self, serve=False):
        trust = [peer["certificate"] for peer in self.trust.peers.values()]
        self.client_tls = tls_context(self.cert, self.key, trust, server=False)
        if serve:
            self.server_tls = tls_context(self.cert, self.key, trust, server=True)

    def healthy(self):
        if self.quarantine.is_set():
            return False
        try:
            self.trust.check()
            require(self.identity[self.key] == read_local(self.key, 16384, private=True)
                    and self.identity[self.cert] == read_local(self.cert, 16384), "Peer identity files changed.")
            with self.vault.transaction() as data:
                require(data["head"] == (digest(data["history"][-1]["body"]) if data["history"]
                                         else self.trust.initial), "Replica head is inconsistent.")
                require(int(time.time()) // STEP >= data["redeemed"].get("step", 0),
                        "Local clock is behind the last recorded authentication window.")
            return True
        except BusyReplica:
            return False
        except (KeyError, *RPC_ERRORS) as error:
            if not self.quarantine.is_set():
                LOGGER.error("Local peer quarantined: %s", error)
                self.quarantine.set()
            return False

    def request(self, target, message):
        peer = self.trust.peers[target]
        try:
            with socket.create_connection((peer["ip"], peer["port"]), timeout=3,
                                          source_address=(self.record["ip"], 0)) as stream:
                with self.client_tls.wrap_socket(stream) as secured:
                    verify_connection(secured, peer["certificate"])
                    write_frame(secured, {**message, "realm": self.trust.realm})
                    return read_frame(secured, timeout=8)
        except RPC_ERRORS:
            return {}

    def fanout(self, messages):
        with ThreadPoolExecutor(max_workers=len(messages)) as pool:
            jobs = {peer: pool.submit(self.request, peer, request) for peer, request in messages.items()}
            return {peer: job.result() for peer, job in jobs.items()}

    def call_all(self, message):
        return self.fanout(dict.fromkeys(self.trust.peers, message))

    def attest(self):
        nonce = secrets.token_hex(32)
        replies = self.call_all({"op": "attest", "nonce": nonce})
        view = self.inspect()
        observed = {}
        for peer, reply in replies.items():
            value = reply.get("status")
            if (reply.get("nonce") != nonce or reply.get("peer") != peer
                    or reply.get("release") != self.trust.pin or value not in ("healthy", "quarantined")):
                value = "unreachable-or-unverified"
            elif value == "healthy":
                revision = reply.get("revision")
                head = reply.get("head")
                if type(revision) is not int or not hex_digest(head):
                    value = "unreachable-or-unverified"
                elif revision < view["revision"]:
                    value = "stale-replica"
                elif revision == view["revision"] and head != view["head"]:
                    value = "inconsistent-replica"
            observed[peer] = value
        return observed

    def inspect(self):
        with self.vault.transaction() as data:
            return {"revision": len(data["history"]), "head": data["head"], "directory": data["state"]}

    def body_fields(self, body, kind, fields):
        return (isinstance(body, dict) and set(body) == {"kind", "realm", "revision", "head", *fields}
                and body["kind"] == kind and body["realm"] == self.trust.realm
                and type(body["revision"]) is int and 0 <= body["revision"] <= MAX_HISTORY
                and hex_digest(body["head"]))

    def auth_shape(self, body):
        return (self.body_fields(body, "sign-in", {"user", "device", "step", "challenge"})
                and identifier(body["user"]) and identifier(body["device"]) and body["device"] in self.trust.peers
                and type(body["step"]) is int and body["step"] >= 0 and hex_digest(body["challenge"]))

    def at_head(self, data, body):
        return len(data["history"]) == body["revision"] and data["head"] == body["head"]

    def verify_ticket(self, ticket, device=None):
        if not isinstance(ticket, dict) or set(ticket) != {"body", "votes"}:
            return None
        body = ticket["body"]
        now = int(time.time()) // STEP
        if (not self.auth_shape(body) or not body["step"] <= now < body["step"] + SESSION_STEPS
                or (device is not None and body["device"] != device)
                or not self.trust.certified(body, ticket["votes"])):
            return None
        return body

    def vote_signin(self, caller, body, code):
        now = int(time.time()) // STEP
        if not self.auth_shape(body) or body["step"] != now or body["device"] != caller or not code_valid(code):
            return AUTH_FAILED
        user = body["user"]
        signature = None
        with self.vault.transaction(write=True) as data:
            account = data["state"]["accounts"].get(user)
            if (data["vote"] or not self.at_head(data, body)
                    or not account or not account["active"] or caller not in account["devices"]):
                return AUTH_FAILED
            log = data["redeemed"]
            if now < log.get("step", 0):
                return AUTH_FAILED
            if now != log.get("step"):
                log.clear()
                log.update(step=now, users={}, devices={})
            row = log["users"].setdefault(user, {"attempts": 0, "vote": None})
            failures = data.setdefault("failures", {})
            throttle = failures.get(user, {"count": 0, "until": 0})
            if throttle["until"] > now:
                return AUTH_FAILED
            if throttle["until"]:
                throttle = {"count": 0, "until": 0}
            sealed = row["vote"]
            seed = base64.b32decode(data["seeds"][user])
            if sealed is not None:
                if (sealed["body"] == body and hmac.compare_digest(totp(seed, now), code)
                        and int(time.time()) // STEP == now):
                    return {"ok": True, "signature": sealed["signature"]}
                return AUTH_FAILED
            if row["attempts"] >= 3 or log["devices"].get(caller, 0) >= 15:
                return AUTH_FAILED
            row["attempts"] += 1
            log["devices"][caller] = log["devices"].get(caller, 0) + 1
            if hmac.compare_digest(totp(seed, now), code):
                signature = sign(self.key, body)
                if int(time.time()) // STEP != now:
                    return AUTH_FAILED
                row["vote"] = {"body": body, "signature": signature}
                failures.pop(user, None)
            else:
                throttle["count"] += 1
                if throttle["count"] >= FAILURE_LIMIT:
                    throttle["until"] = now + COOLDOWN_STEPS
                failures[user] = throttle
        return {"ok": True, "signature": signature} if signature else AUTH_FAILED

    def login(self, user, codes, uid=None):
        if not self.healthy():
            return LOOKUP_FAILED
        view = self.inspect()
        body = {"kind": "sign-in", "realm": self.trust.realm, "user": user, "device": self.member,
                "step": int(time.time()) // STEP, "challenge": secrets.token_hex(32),
                "revision": view["revision"], "head": view["head"]}
        replies = self.fanout({
            name: {"op": "sign-in", "body": body, "code": codes[peer["factor"]]}
            for name, peer in self.trust.peers.items()
        })
        votes = self.collect_votes(body, replies)
        if len(votes) < QUORUM or int(time.time()) // STEP != body["step"]:
            return AUTH_FAILED
        with self.vault.transaction(write=True) as data:
            if not self.at_head(data, body):
                return LOOKUP_FAILED
            clients = data["clients"]
            for slot, previous in tuple(clients.items()):
                if body["step"] >= previous["body"]["step"] + SESSION_STEPS:
                    clients.pop(slot)
            if len(clients) >= 256 and self.session_slot(user, uid) not in clients:
                return LOOKUP_FAILED
            clients[self.session_slot(user, uid)] = {"body": body, "votes": votes}
        return {"ok": True}

    @staticmethod
    def session_slot(user, uid):
        return f"{uid if uid is not None else os.getuid()}:{user}"

    def ticket(self, user, uid=None):
        with self.vault.transaction() as data:
            return data["clients"].get(self.session_slot(user, uid))

    def logout(self, user, uid=None):
        with self.vault.transaction(write=True) as data:
            data["clients"].pop(self.session_slot(user, uid), None)
        return {"ok": True}

    def local_action(self, request, uid=None):
        user, command = request.get("user"), request.get("op")
        if not identifier(user) or not self.healthy():
            return DENIED
        if command == "login":
            codes = request.get("codes")
            if not isinstance(codes, (list, tuple)) or len(codes) != 2 or not all(map(code_valid, codes)):
                return AUTH_FAILED
            return self.login(user, codes, uid)
        if command == "logout":
            return self.logout(user, uid)
        if command == "manage":
            target, active = request.get("target"), request.get("active")
            if identifier(target) and type(active) is bool:
                return self.manage(user, target, active, uid)
            return DENIED
        if command in ("get", "check"):
            via, resource, action = (request.get(field) for field in ("via", "resource", "action"))
            if all(map(identifier, (via, resource, action))) and via in self.trust.peers:
                return self.request(via, {"op": command, "ticket": self.ticket(user, uid),
                                          "resource": resource, "action": action})
        return DENIED

    def collect_votes(self, body, replies):
        return {peer: reply["signature"] for peer, reply in replies.items()
                if reply.get("ok") is True and verify(self.trust.keys[peer], body, reply.get("signature"))}

    def authorize(self, request):
        # The request comes directly from the enrolled device or from an enrolled
        # resource peer. In the latter case it still names the original device.
        device, resource, action = (request.get(key) for key in ("device", "resource", "action"))
        if not all(identifier(value) for value in (device, resource, action)):
            return DENIED
        ticket = self.verify_ticket(request.get("ticket"), device)
        if not ticket:
            return DENIED
        with self.vault.transaction() as data:
            if (not data["vote"] and self.at_head(data, ticket)
                    and allows(data["state"], ticket["user"], device, resource, action)):
                return {"ok": True}
        return DENIED

    def resource(self, caller, request):
        resource, action = request.get("resource"), request.get("action")
        if not identifier(resource) or not identifier(action):
            return DENIED
        ticket = request.get("ticket")
        if not self.verify_ticket(ticket, caller):
            return DENIED
        votes = self.call_all({"op": "authorize", "device": caller, "resource": resource,
                               "action": action, "ticket": ticket})
        if sum(reply.get("ok") is True for reply in votes.values()) < QUORUM:
            return DENIED
        if request["op"] == "check":
            return {"ok": True}
        if action != "read":
            return DENIED
        view = self.inspect()
        if not self.at_head_like(view, ticket["body"]):
            return LOOKUP_FAILED
        content = read_local(self.path / "resources" / resource, MAX_RESOURCE)
        if hashlib.sha256(content).hexdigest() != view["directory"]["resources"][resource]["sha256"]:
            LOGGER.error("Local peer quarantined: resource %s differs from the signed replica.", resource)
            self.quarantine.set()
            return DENIED
        return {"ok": True, "content": base64.b64encode(content).decode("ascii")}

    @staticmethod
    def at_head_like(view, body):
        return view["revision"] == body["revision"] and view["head"] == body["head"]

    def update_shape(self, body):
        return (self.body_fields(body, "directory-change", {"change", "publisher"})
                and 1 <= body["revision"] <= MAX_HISTORY
                and body["publisher"] == self.trust.publisher(body["revision"])
                and isinstance(body["change"], dict) and set(body["change"]) == {"actor", "target", "active"}
                and all(identifier(body["change"][field]) for field in ("actor", "target"))
                and type(body["change"]["active"]) is bool)

    @staticmethod
    def intent(body, ticket):
        return {"kind": "management-intent", "proposal": body, "ticket": digest(ticket)}

    def verify_intent(self, body, proof, device=None):
        ticket = proof.get("ticket")
        actor = self.verify_ticket(ticket, device)
        if (actor and actor["revision"] + 1 == body["revision"] and actor["head"] == body["head"]
                and actor["user"] == body["change"]["actor"]
                and verify(self.trust.keys[actor["device"]], self.intent(body, actor), proof.get("intent"))):
            return actor
        return None

    def manage(self, user, target, active, uid=None):
        ticket = self.ticket(user, uid)
        if not ticket:
            return DENIED
        actor = ticket["body"]
        revision = actor["revision"] + 1
        publisher = self.trust.publisher(revision)
        body = {"kind": "directory-change", "realm": self.trust.realm, "publisher": publisher,
                "revision": revision, "head": actor["head"],
                "change": {"actor": user, "target": target, "active": active}}
        approval = sign(self.key, self.intent(body, actor))
        return self.request(publisher, {"op": "manage", "body": body, "ticket": ticket, "intent": approval})

    def vote_update(self, caller, request):
        body = request.get("body")
        if not self.update_shape(body) or caller != body["publisher"]:
            return DENIED
        with self.vault.transaction() as data:
            locked = data["vote"]
            if locked and locked["body"] == body:
                return {"ok": True, "signature": locked["signature"]}
        # Two distinct receipts guarantee an earlier honest approval under the
        # one-fault assumption. They authorize recovery of this exact proposal.
        if not self.verify_intent(body, request) and not self.trust.certified(body, request.get("witness"), minimum=2):
            return DENIED
        with self.vault.transaction(write=True) as data:
            if body["revision"] != len(data["history"]) + 1 or body["head"] != data["head"]:
                return DENIED
            locked = data["vote"]
            if locked:
                if locked["body"] == body:
                    return {"ok": True, "signature": locked["signature"]}
                return DENIED
            apply(data["state"], body["change"])
            signature = sign(self.key, body)
            data["vote"] = {"body": body, "signature": signature}
        return {"ok": True, "signature": signature}

    def accept(self, record):
        if not isinstance(record, dict) or set(record) != {"body", "votes"}:
            return DENIED
        body = record["body"]
        if not self.update_shape(body) or not self.trust.certified(body, record["votes"]):
            return DENIED
        with self.vault.transaction(write=True) as data:
            revision = len(data["history"])
            if body["revision"] <= revision:
                return {"ok": data["history"][body["revision"] - 1]["body"] == body}
            if body["revision"] != revision + 1 or body["head"] != data["head"]:
                return DENIED
            data["state"] = apply(data["state"], body["change"])
            data["head"] = digest(body)
            data["history"].append(record)
            data["vote"] = data["pending"] = None
            data["clients"].clear()
        return {"ok": True}

    def publish(self, caller, request):
        with self.publisher_lock:
            body = request.get("body")
            if not self.update_shape(body) or body["publisher"] != self.member:
                return DENIED
            actor = self.verify_intent(body, request, caller)
            if not actor:
                return DENIED
            change = body["change"]
            with self.vault.transaction(write=True) as data:
                if not self.at_head(data, actor):
                    return LOOKUP_FAILED
                if data["state"]["accounts"].get(change["target"], {}).get("active") is change["active"]:
                    return DENIED
                apply(data["state"], change)
                pending = data["pending"]
                if pending and pending["body"] != body:
                    return LOOKUP_FAILED
                data["pending"] = {"body": body, "ticket": request["ticket"], "intent": request["intent"],
                                   "witness": pending.get("witness", {}) if pending else {}}
            return self.complete_pending()

    def complete_pending(self):
        with self.vault.transaction() as data:
            pending = data["pending"]
        if not pending:
            return {"ok": True}
        body = pending["body"]
        replies = self.call_all({"op": "vote-update", **pending})
        votes = {**pending.get("witness", {}), **self.collect_votes(body, replies)}
        if 2 <= len(votes) < QUORUM:
            with self.vault.transaction(write=True) as data:
                if data["pending"] and data["pending"]["body"] == body:
                    data["pending"]["witness"] = votes
            replies = self.call_all({"op": "vote-update", **pending, "witness": votes})
            votes.update(self.collect_votes(body, replies))
        if len(votes) < QUORUM:
            return LOOKUP_FAILED
        commit = {"body": body, "votes": votes}
        if not self.accept(commit)["ok"]:
            return LOOKUP_FAILED
        self.call_all({"op": "commit", "record": commit})
        LOGGER.info("Committed directory revision %d actor=%s target=%s active=%s", body["revision"],
                    body["change"]["actor"], body["change"]["target"], body["change"]["active"])
        return {"ok": True, "revision": body["revision"]}

    def sync(self):
        with self.maintenance:
            # Fetch consecutive certified mutations independently of the original publisher.
            for _ in range(16):
                revision = self.inspect()["revision"]
                replies = self.call_all({"op": "sync", "revision": revision})
                if not any(self.accept(reply["record"]).get("ok") for reply in replies.values()
                           if reply.get("record")):
                    break

    def dispatch(self, caller, request):
        op = request.get("op")
        if request.get("realm") != self.trust.realm:
            return DENIED
        healthy = self.healthy()
        if op == "attest" and hex_digest(request.get("nonce")):
            status = "quarantined" if self.quarantine.is_set() else "healthy" if healthy else "busy"
            response = {"ok": healthy, "status": status,
                        "peer": self.member, "nonce": request["nonce"], "release": self.trust.pin}
            if healthy:
                view = self.inspect()
                response.update(revision=view["revision"], head=view["head"])
            return response
        if not healthy:
            return LOOKUP_FAILED
        if op == "sign-in":
            return self.vote_signin(caller, request.get("body"), request.get("code"))
        if op == "authorize":
            return self.authorize(request)
        if op in ("check", "get"):
            return self.resource(caller, request)
        if op == "manage":
            return self.publish(caller, request)
        if op == "vote-update":
            return self.vote_update(caller, request)
        if op == "commit":
            return self.accept(request.get("record"))
        if op == "sync" and type(request.get("revision")) is int:
            with self.vault.transaction() as data:
                revision = request["revision"]
                if 0 <= revision < len(data["history"]):
                    return {"ok": True, "record": data["history"][revision]}
        return DENIED

    def stream(self, stream, source, slots):
        try:
            with stream:
                stream.settimeout(5)
                with self.server_tls.wrap_socket(stream, server_side=True) as secured:
                    caller = "p-" + hashlib.sha256(secured.getpeercert(binary_form=True)).hexdigest()
                    member = self.addresses.get(caller)
                    if member and self.trust.peers[member]["ip"] == source:
                        verify_connection(secured, self.trust.peers[member]["certificate"])
                        request = read_frame(secured, timeout=6)
                        try:
                            reply = self.dispatch(member, request)
                        except (KeyError, AttributeError, *RPC_ERRORS):
                            reply = DENIED
                        write_frame(secured, reply)
        except RPC_ERRORS:
            # Connection-level failure (reset, truncated frame, TLS error). The
            # peer is unauthenticated, so nothing is logged per-connection —
            # an unauthenticated sender cannot fill or spoof the peer log.
            LOGGER.debug("Peer connection failed.")
        finally:
            slots.release()

    def monitor(self):
        while True:
            if self.healthy():
                try:
                    current = self.attest()
                    for peer, state in current.items():
                        if state != self.verdicts.get(peer):
                            LOGGER.info("Peer integrity %s %s", peer, state)
                    self.verdicts = current
                    self.sync()
                    with self.publisher_lock:
                        self.complete_pending()
                except RPC_ERRORS:
                    LOGGER.warning("Peer maintenance will retry.")
            time.sleep(5)

    def control_listener(self, path):
        parent = path.parent.lstat()
        require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.getuid() and parent.st_mode & 0o022 == 0,
                "The local control socket needs a protected, service-owned directory.")
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            server.bind(str(path))
            path.chmod(0o660)
            server.listen(12)
            return server
        except BaseException:
            server.close()
            raise

    def local_stream(self, stream, seats):
        try:
            with stream:
                uid = local_uid(stream)
                request = read_frame(stream, timeout=4)
                write_frame(stream, self.local_action(request, uid))
        except RPC_ERRORS:
            LOGGER.debug("Local control connection failed.")
        finally:
            seats.release()

    def serve_local(self, server):
        seats = threading.BoundedSemaphore(8)
        with ThreadPoolExecutor(max_workers=8) as workers:
            while True:
                stream, _ = server.accept()
                if seats.acquire(blocking=False):
                    workers.submit(self.local_stream, stream, seats)
                else:
                    stream.close()

    def serve(self, control=None):
        require(self.healthy(), "Peer cannot start with invalid integrity.")
        self.configure_tls(serve=True)
        if control is not None:
            listener = self.control_listener(control)
            threading.Thread(target=self.serve_local, args=(listener,), daemon=True).start()
        with listen_peer(self.record["ip"], self.record["port"]) as server, ThreadPoolExecutor(max_workers=20) as workers:
            threading.Thread(target=self.monitor, daemon=True).start()
            LOGGER.info("Swarm peer %s ready on %s:%d", self.member, self.record["ip"], self.record["port"])
            while True:
                stream, address = server.accept()
                source = address[0]
                slots = self.sources.get(source)
                if slots and slots.acquire(blocking=False):
                    workers.submit(self.stream, stream, source, slots)
                else:
                    stream.close()
