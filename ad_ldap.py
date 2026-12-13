"""Live AD DS identity checks using the operating system's OpenLDAP client."""

import base64
import hashlib
import logging
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import time

LOGGER = logging.getLogger(__name__)
SID = re.compile(r"S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+")
DNS_NAME = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?")
ACCOUNT_DISABLED = 0x2
ACCOUNT_LOCKED = 0x10
SMARTCARD_REQUIRED = 0x40000
WINDOWS_EPOCH = 116444736000000000
NEVER_EXPIRES = 9223372036854775807
ATTRIBUTE = re.compile(rb"([A-Za-z][A-Za-z0-9-]*)(::|:) (.*)")


def valid_dn(value):
    return isinstance(value, str) and 0 < len(value) <= 2048 and "=" in value and not any(
        character in value for character in "\0\r\n"
    )


def sid_string(value):
    if len(value) < 8 or value[0] != 1 or value[1] > 15 or len(value) != 8 + value[1] * 4:
        raise ValueError("Invalid binary SID.")
    authority = int.from_bytes(value[2:8], "big")
    subauthorities = [int.from_bytes(value[index:index + 4], "little") for index in range(8, len(value), 4)]
    return "-".join(map(str, ("S", 1, authority, *subauthorities)))


def single_entry(raw):
    if not raw or len(raw) > 131072:
        return {}
    entries = raw.strip().split(b"\n\n")
    if len(entries) != 1:
        raise ValueError("Expected a single LDAP entry.")
    attributes = {}
    for line in entries[0].splitlines():
        match = ATTRIBUTE.fullmatch(line)
        if not match:
            # Reject ranged results, references, URL-valued data and folded lines.
            raise ValueError("Unexpected or partial LDAP response.")
        name, separator, value = match.groups()
        if separator == b"::":
            value = base64.b64decode(value, validate=True)
        attributes.setdefault(name.lower().decode("ascii"), []).append(value)
    if len(attributes.get("dn", ())) != 1:
        raise ValueError("Missing LDAP entry DN.")
    return attributes


def one(attributes, name):
    values = attributes.get(name, ())
    if len(values) != 1:
        raise ValueError("Directory attribute missing or ambiguous.")
    return values[0]


def eligible_groups(raw, expected_sid, mapping, now):
    attributes = single_entry(raw)
    if not attributes or sid_string(one(attributes, "objectsid")) != expected_sid:
        return None
    control = int(one(attributes, "useraccountcontrol"))
    computed = int(one(attributes, "msds-user-account-control-computed"))
    expires = int(one(attributes, "accountexpires"))
    if (
        control & ACCOUNT_DISABLED or computed & ACCOUNT_LOCKED or not control & SMARTCARD_REQUIRED
        or (expires not in (0, NEVER_EXPIRES) and expires <= WINDOWS_EPOCH + int(now * 10000000))
    ):
        return None
    sids = {sid_string(value) for value in attributes.get("tokengroups", ())}
    if not sids:
        return None
    return {name for name, sid in mapping.items() if sid in sids}


class ActiveDirectory:
    def __init__(self, config, ca_path, secret_path):
        self.config = config
        self.ca_path = ca_path
        self.secret_path = secret_path
        self.command = shutil.which("ldapsearch")
        if not self.command:
            raise ValueError("Install the OpenLDAP ldapsearch command on AD verifier peers.")
        self.credentials()

    def credentials(self):
        with self.ca_path.open("rb") as file:
            ca = file.read(262145)
        if len(ca) > 262144 or hashlib.sha256(ca).hexdigest() != self.config["ca_sha256"]:
            raise ValueError("LDAPS CA bundle does not match signed policy.")
        descriptor = os.open(self.secret_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as file:
            info = os.fstat(file.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise ValueError("Unsafe LDAP bind secret file permissions.")
            secret = file.read(4097)
        if not secret or len(secret) > 4096 or any(character in secret for character in (b"\r", b"\n", b"\0")):
            raise ValueError("LDAP bind secret must be a single non-empty value without a newline.")
        return ca, secret

    def groups(self, user, account):
        try:
            ca, secret = self.credentials()
            # Use private copies so the verified CA and the secret consumed by
            # ldapsearch cannot change between validation and connection.
            with tempfile.TemporaryDirectory(prefix="private-ad-ldap-") as directory:
                trust = Path(directory) / "ca.pem"
                password = Path(directory) / "bind"
                empty_trust = Path(directory) / "empty-trust"
                empty_trust.mkdir()
                trust.write_bytes(ca)
                password.touch(mode=0o600)
                # lgtm[py/clear-text-storage-sensitive-data] Best-effort code
                # path: the secret is the already-validated bind credential,
                # written 0600 into a freshly created, owner-only tempdir
                # because ldapsearch -y cannot take the credential any other
                # way (no env or stdin channel). Mode and dir are checked
                # explicitly; the directory is removed with it. accepted risk:
                # a fully compromised OS already implies compromise.
                password.write_bytes(secret)
                environment = {
                    "PATH": "/usr/bin:/bin",
                    "LC_ALL": "C",
                    "LDAPCONF": "/dev/null",
                    "LDAPRC": str(Path(directory) / "ldaprc"),
                    "LDAPTLS_CACERT": str(trust),
                    "LDAPTLS_CACERTDIR": str(empty_trust),
                    "LDAPTLS_REQCERT": "demand",
                    "LDAPTLS_REQSAN": "demand",
                    "LDAPTLS_PROTOCOL_MIN": "3.3",
                    "OPENSSL_CONF": "/dev/null",
                }
                argv = [
                    self.command, "-LLL", "-x", "-o", "ldif-wrap=no", "-o", "nettimeout=4",
                    "-H", "ldaps://" + self.config["host"] + ":636", "-D", self.config["bind_dn"],
                    "-y", str(password), "-b", account["ad_dn"], "-s", "base", "-z", "1", "-l", "4",
                    f"(&(objectCategory=person)(objectClass=user)(sAMAccountName={user}))",
                    "objectSid", "userAccountControl", "msDS-User-Account-Control-Computed",
                    "accountExpires", "tokenGroups",
                ]
                result = subprocess.run(
                    argv, env=environment, cwd=directory, stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL, timeout=6, check=False,
                )
            if result.returncode:
                LOGGER.warning("Live AD lookup returned LDAP client status %d. Access denied.", result.returncode)
                return None
            return eligible_groups(result.stdout, account["ad_sid"], self.config["group_sids"], time.time())
        except (OSError, ValueError, subprocess.SubprocessError):
            LOGGER.warning("Live AD lookup failed. Access denied.")
            return None
