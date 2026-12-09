"""Network guard loaded by the Python processes in the E2E harness."""

import ipaddress
import os
import sys


def loopback(host):
    if isinstance(host, bytes):
        host = host.decode("ascii", errors="replace")
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def network_guard(event, args):
    if event in ("socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr"):
        host = args[0]
        if host is None:
            return
    elif event in ("socket.connect", "socket.sendto"):
        address = args[1]
        if not isinstance(address, tuple):
            return  # Unix-domain socket, not an internet address.
        host = address[0]
    else:
        return
    if loopback(host):
        return
    message = "test network guard blocked a non-loopback request"
    with open(os.environ["FASTVULN_E2E_NETWORK_VIOLATION"], "a", encoding="utf-8") as log:
        log.write(message + "\n")
    raise PermissionError(message)


if "FASTVULN_E2E_NETWORK_VIOLATION" in os.environ:
    sys.addaudithook(network_guard)
