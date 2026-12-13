"""Length-bounded JSON and mutually authenticated TLS over direct private streams."""

import hashlib
import hmac
import ipaddress
import json
import os
import socket
import ssl
import struct
import time

MAX_FRAME = 128 * 1024
GROUP = b"\x11\xec"  # IANA TLS NamedGroup X25519MLKEM768 (4588).
SIGNATURE = b"\x09\x05"  # IANA TLS SignatureScheme mldsa65.


PRIVATE_NETWORKS = tuple(ipaddress.ip_network(network) for network in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "fc00::/7", "::1/128",
))


def private_endpoint(host, port):
    if not isinstance(host, str) or "%" in host or type(port) is not int or not 1024 <= port <= 65535:
        raise ValueError("Use a private IP literal and a port from 1024 to 65535.")
    ip = ipaddress.ip_address(host)
    if not any(ip in network for network in PRIVATE_NETWORKS) or str(ip) != host:
        raise ValueError("Use a canonical private IPv4, IPv6 ULA, or loopback address.")
    return (host, port)


def connect_peer(host, port):
    return socket.create_connection(private_endpoint(host, port), timeout=15)


def listen_peer(host, port):
    endpoint = private_endpoint(host, port)
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    return socket.create_server(endpoint, family=family, backlog=32)


def activated_listener(endpoint):
    if os.environ.get("LISTEN_PID") != str(os.getpid()) or os.environ.get("LISTEN_FDS") != "1":
        raise ValueError("Expected one systemd activation socket for this process.")
    listener = socket.socket(fileno=3)
    if listener.getsockname()[:2] != endpoint or not listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN):
        listener.close()
        raise ValueError("The activation socket does not match the signed peer endpoint.")
    return listener


def read_exact(stream, size, deadline=None):
    data = bytearray()
    while len(data) < size:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Frame deadline expired.")
            stream.settimeout(remaining)
        chunk = stream.recv(size - len(data))
        if not chunk:
            raise EOFError("Peer disconnected.")
        data.extend(chunk)
    return bytes(data)


def read_frame(stream, timeout=240):
    deadline = time.monotonic() + timeout
    size = struct.unpack("!I", read_exact(stream, 4, deadline))[0]
    if not 0 < size <= MAX_FRAME:
        raise ValueError("Invalid frame length.")
    data = json.loads(read_exact(stream, size, deadline))
    if not isinstance(data, dict):
        raise ValueError("Invalid frame.")
    return data


def write_frame(stream, data):
    payload = json.dumps(data, separators=(",", ":"), ensure_ascii=True).encode()
    if not 0 < len(payload) <= MAX_FRAME:
        raise ValueError("Invalid frame length.")
    stream.sendall(struct.pack("!I", len(payload)) + payload)


def server_hello_group(data):
    # Handshake header, legacy version, random, echoed session ID and cipher.
    offset = 39 + data[38] + 2 + 1
    end = offset + 2 + int.from_bytes(data[offset:offset + 2], "big")
    if end != len(data):
        raise ssl.SSLError("Invalid ServerHello length.")
    offset += 2
    while offset + 4 <= end:
        extension, length = struct.unpack("!HH", data[offset:offset + 4])
        offset += 4
        if offset + length > end:
            break
        if extension == 51 and length >= 2:
            return data[offset:offset + 2]
        offset += length
    return None


def observe_tls(connection, direction, version, content_type, message_type, data):
    if int(content_type) != 22:
        return
    if int(message_type) == 2:
        if server_hello_group(data) != GROUP:
            raise ssl.SSLError("Hybrid TLS key exchange is required.")
        connection.hybrid = True
    if int(message_type) == 15:
        if data[4:6] != SIGNATURE:
            raise ssl.SSLError("ML-DSA-65 peer authentication is required.")
        setattr(connection, "mldsa_" + direction, True)


def certificate_fingerprint(pem):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).digest()


def peer_id(pem):
    return "p-" + certificate_fingerprint(pem.strip()).hex()


def tls_context(cert_path, key_path, trusted_pems, server):
    if ssl.OPENSSL_VERSION_INFO < (3, 5) or not hasattr(ssl.SSLContext, "_msg_callback"):
        raise RuntimeError("CPython with OpenSSL 3.5+ TLS inspection is required.")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    # The explicit leaf pin below replaces DNS-name matching.
    context.check_hostname = False
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.options |= ssl.OP_NO_TICKET
    if server:
        context.num_tickets = 0
    context.load_verify_locations(cadata="\n".join(trusted_pems))
    context.load_cert_chain(cert_path, key_path)
    context._msg_callback = observe_tls
    return context


def verify_connection(connection, expected_pem):
    if (
        connection.version() != "TLSv1.3"
        or connection.cipher()[0] != "TLS_AES_256_GCM_SHA384"
        or not all(getattr(connection, flag, False) for flag in ("hybrid", "mldsa_read", "mldsa_write"))
        or not hmac.compare_digest(
            hashlib.sha256(connection.getpeercert(binary_form=True)).digest(),
            certificate_fingerprint(expected_pem),
        )
    ):
        raise ssl.SSLError("Peer failed the TLS identity or cryptographic policy check.")
