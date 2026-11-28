#!/usr/bin/env python3
"""Check MathWorks mutex binding/listening in a notebook without starting MATLAB."""

import argparse
import errno
import os
import socket
import tempfile
import uuid


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expect-mathworks-denied", action="store_true")
    args = parser.parse_args()

    # kubectl exec may enter as root; notebook applications normally use UID 1000.
    if os.geteuid() == 0:
        os.setgroups([])
        os.setgid(1000)
        os.setuid(1000)
    if os.geteuid() != 1000:
        raise SystemExit("Run this probe as notebook UID 1000 or root.")
    with open("/proc/self/attr/current") as current:
        profile = current.read().strip()
    print(f"AppArmor: {profile}; UID: {os.geteuid()}")
    if profile != "notebook (enforce)":
        raise SystemExit("Expected the enforced notebook profile.")

    suffix = "neurocloud-probe-" + uuid.uuid4().hex
    cases = [
        ("MathWorks mutex", "mw-mutex::1000::" + suffix,
         not args.expect_mathworks_denied),
        ("unrelated abstract socket", suffix, False),
        ("different UID prefix", "mw-mutex::1001::" + suffix, False),
        ("different MathWorks prefix", "mw-other::1000::" + suffix, False),
    ]
    failures = []
    for sock_type in (socket.SOCK_STREAM, socket.SOCK_DGRAM, socket.SOCK_SEQPACKET):
        for label, name, expected in cases:
            with socket.socket(socket.AF_UNIX, sock_type) as sock:
                try:
                    sock.bind("\0" + name)
                    allowed = True
                except OSError as exc:
                    if exc.errno != errno.EACCES:
                        raise
                    allowed = False
                if allowed and expected and sock_type != socket.SOCK_DGRAM:
                    try:
                        sock.listen(1)
                        print(f"PASS: {sock_type.name}: {label}: listen allowed")
                    except OSError as exc:
                        if exc.errno != errno.EACCES:
                            raise
                        print(f"FAIL: {sock_type.name}: {label}: listen denied")
                        failures.append((sock_type.name, label, "listen"))
            passed = allowed == expected
            print(f"{'PASS' if passed else 'FAIL'}: {sock_type.name}: {label}: "
                  f"{'allowed' if allowed else 'denied'}")
            if not passed:
                failures.append((sock_type.name, label))

    with tempfile.TemporaryDirectory(prefix="neurocloud-socket-probe-") as directory:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.bind(directory + "/socket")
            print("PASS: filesystem socket allowed")
    if failures:
        raise SystemExit(f"Unexpected socket policy results: {failures}")


if __name__ == "__main__":
    main()
