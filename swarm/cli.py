"""Command line for the standalone private swarm."""

import argparse
import base64
import getpass
import json
import logging
import os
import pwd
import socket
import subprocess
import sys
from pathlib import Path

from swarm_model import (
    Trust,
    Vault,
    digest,
    install_replica,
    make_peer,
    read_local,
    sign,
    validate_directory,
)
from swarm_node import Node, local_uid

from directory import IntegrityError, identifier, require
from transport import read_frame, write_frame

USER_COMMANDS = ("login", "logout", "get", "check", "manage")


def user_arguments(parser, command):
    parser.add_argument("user")
    if command in ("get", "check"):
        parser.add_argument("resource")
        parser.add_argument("--via", required=True)
    if command == "check":
        parser.add_argument("action")
    if command == "manage":
        parser.add_argument("target")
        parser.add_argument("active", choices=("enable", "disable"))


def arguments():
    cli = argparse.ArgumentParser(description=__doc__)
    commands = cli.add_subparsers(dest="command", required=True)
    gen = commands.add_parser("init", help="Generate this PC's local keys.")
    gen.add_argument("--node", type=Path, required=True)
    gen.add_argument("--ip", required=True)
    gen.add_argument("--port", default=19481, type=int)
    gen.add_argument("--factor", required=True, type=int, choices=(0, 1))
    gen.add_argument("--state-key", type=Path)
    draft = commands.add_parser("sign-enrollment", help="Sign the initial directory digest and the enrolled peers.")
    draft.add_argument("--genesis", type=Path, required=True)
    draft.add_argument("--signer", type=Path, required=True)
    draft.add_argument("--output", type=Path, required=True)
    draft.add_argument("--peer", type=Path, nargs=4, required=True)
    local = commands.add_parser("local", help="Use the service without access to its state or private keys.")
    local.add_argument("--socket", required=True, type=Path)
    local.add_argument("--service-user", default="private-swarm")
    operations = local.add_subparsers(dest="operation", required=True)
    for command in ("install", "serve", "replica", "audit", "backup", *USER_COMMANDS):
        action = commands.add_parser(command)
        action.add_argument("--node", type=Path, required=True)
        action.add_argument("--enrollment", type=Path, required=True)
        action.add_argument("--member", required=True)
        action.add_argument("--state-key", type=Path)
        if command == "serve":
            action.add_argument("--control", type=Path)
        if command == "backup":
            action.add_argument("--output", type=Path, required=True)
        if command in USER_COMMANDS:
            user_arguments(action, command)
            user_arguments(operations.add_parser(command), command)
    return cli.parse_args()


def provision(args, anchor, release, pin):
    peers = {spec.parent.name: json.loads(read_local(spec, 16384)) for spec in args.peer}
    require(len(peers) == 4 and all(map(identifier, peers)), "Supply four uniquely named peer directories.")
    state = json.loads(read_local(args.genesis, 65536))
    validate_directory(state, peers)
    enrollment = {"peers": peers, "initial": digest(state), "release": pin}
    proof = sign(args.signer, enrollment)
    with args.output.open("x", encoding="ascii") as file:
        json.dump(enrollment, file, sort_keys=True, indent=2)
    with Path(str(args.output) + ".sig").open("x", encoding="ascii") as file:
        file.write(proof + "\n")
    Trust(args.output, anchor, release, pin)


def user_request(args, command):
    require(identifier(args.user), "Invalid account name.")
    message = {"op": command, "user": args.user}
    if command == "login":
        require(sys.stdin.isatty(), "Enter the codes at an interactive terminal.")
        message["codes"] = [getpass.getpass("8-digit code from authenticator " + tag + ": ") for tag in ("A", "B")]
    elif command == "manage":
        message.update(target=args.target, active=args.active == "enable")
    elif command in ("get", "check"):
        message.update(via=args.via, resource=args.resource, action=args.action if command == "check" else "read")
    return message


def report(command, result):
    if result.get("ok") is not True:
        print(result.get("error", "No healthy peer responded."), file=sys.stderr)
        return 1
    if command == "get":
        sys.stdout.buffer.write(base64.b64decode(result["content"], validate=True))
    elif command == "login":
        print("Signed in with a quorum.")
    elif command == "manage":
        print(f"Committed directory revision {result['revision']}. Sign in again to use the new policy.")
    elif command == "logout":
        print("Cleared the local session.")
    else:
        print("Access allowed.")
    return 0


def use_local(args):
    identity = args.service_user
    uid = int(identity) if identity.isdecimal() else pwd.getpwnam(identity).pw_uid
    message = user_request(args, args.operation)
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(4)
        connection.connect(str(args.socket))
        require(local_uid(connection) == uid,
                "The local control socket does not belong to the configured service user.")
        write_frame(connection, message)
        return report(args.operation, read_frame(connection, timeout=20))


def main(release, anchor, pin):
    os.umask(0o077)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    args = arguments()
    try:
        if args.command == "local":
            return use_local(args)
        if args.command == "init":
            make_peer(args.node, args.ip, args.port, args.factor, args.state_key)
            return 0
        if args.command == "sign-enrollment":
            provision(args, anchor, release, pin)
            return 0
        trust = Trust(args.enrollment, anchor, release, pin)
        require(args.member in trust.peers, "Unknown enrolled peer.")
        if args.command == "install":
            vault = Vault(args.node, trust.realm, args.member, args.state_key)
            packet = sys.stdin.buffer.read(65537)
            require(len(packet) <= 65536, "Swarm installation packet is too large.")
            install_replica(vault, trust, json.loads(packet))
            return 0
        node = Node(args.node, trust, args.member, args.state_key)
        if args.command == "serve":
            node.serve(args.control)
            return 0
        require(node.healthy(), "Peer failed its local integrity check.")
        if args.command == "replica":
            print(json.dumps(node.inspect(), sort_keys=True))
        elif args.command == "backup":
            node.vault.backup(args.output)
        else:
            node.configure_tls()
            if args.command == "audit":
                print(json.dumps(node.attest(), sort_keys=True))
            else:
                return report(args.command, node.local_action(user_request(args, args.command)))
        return 0
    except KeyboardInterrupt:
        return 130
    except (IntegrityError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        logging.error("%s", error if isinstance(error, IntegrityError) else "Swarm operation failed.")
        return 3
