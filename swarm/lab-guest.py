"""Serial control agent for the four isolated QEMU test PCs."""

import base64
import errno
import json
import logging
import os
import pty
import select
import signal
import subprocess
import time
import tty

LAB = "/var/swarm"
LOGGER = logging.getLogger("swarm-lab-guest")


def terminal(args, codes, timeout):
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(args[0], args)
    prompts = (b"8-digit code from authenticator A:", b"8-digit code from authenticator B:")
    out = bytearray()
    sent = 0
    dead = False
    deadline = time.monotonic() + timeout
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
                raise TimeoutError("Guest login exceeded its deadline.")
            try:
                packet = os.read(fd, 8192)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                break
            if not packet:
                break
            out.extend(packet)
            if sent < len(codes) and prompts[sent] in out:
                os.write(fd, codes[sent].encode("ascii") + b"\n")
                sent += 1
        _, code = os.waitpid(pid, 0)
        dead = True
        return os.waitstatus_to_exitcode(code), bytes(out)
    finally:
        os.close(fd)
        if not dead:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                # The child already exited on its own; still reap it below.
                LOGGER.debug("Lab-guest child already exited.")
            os.waitpid(pid, 0)


def execute(request):
    argv = request["args"]
    timeout = request.get("timeout", 25)
    if "codes" in request:
        status, output = terminal(argv, request["codes"], timeout)
    else:
        command = subprocess.run(argv, input=base64.b64decode(request.get("stdin", ""), validate=True),
                                 timeout=timeout, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        status, output = command.returncode, command.stdout
    return {"status": status, "output": base64.b64encode(output).decode()}


def main():
    os.umask(0o077)
    os.chdir(LAB)
    with open("/dev/ttyS1", "r+b", buffering=0) as port:
        tty.setraw(port.fileno())
        while line := port.readline():
            request = {}
            try:
                request = json.loads(line)
                response = execute(request)
            except (OSError, ValueError, KeyError, subprocess.SubprocessError):
                response = {"status": 125, "output": ""}
            response["id"] = request.get("id")
            packet = memoryview((json.dumps(response, separators=(",", ":")) + "\n").encode("ascii"))
            while packet:
                packet = packet[port.write(packet):]


if __name__ == "__main__":
    main()
