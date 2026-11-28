#!/usr/bin/env python3
"""Check CUDA UVM socket bind/listen policy without a GPU or CUDA installation."""

import argparse
import errno
import os
import socket


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expect-cuda-denied", action="store_true")
    args = parser.parse_args()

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

    namespace = os.stat("/proc/self/ns/pid").st_ino
    address = f"cuda-uvmfd-{namespace}-{os.getpid()}"
    expected = not args.expect_cuda_denied
    cases = [
        ("CUDA", socket.SOCK_SEQPACKET, address, expected),
        # NVIDIA's audit entries include a trailing NUL in the abstract address.
        ("CUDA with trailing NUL", socket.SOCK_SEQPACKET, address + "\0", expected),
        ("CUDA stream", socket.SOCK_STREAM, address, False),
        ("CUDA datagram", socket.SOCK_DGRAM, address, False),
        ("unrelated name", socket.SOCK_SEQPACKET,
         f"neurocloud-cuda-probe-{os.getpid()}", False),
    ]
    failures = []
    for label, sock_type, name, allowed in cases:
        with socket.socket(socket.AF_UNIX, sock_type) as sock:
            try:
                sock.bind("\0" + name)
                bound = True
            except OSError as exc:
                if exc.errno != errno.EACCES:
                    raise
                bound = False
            passed = bound == allowed
            print(f"{'PASS' if passed else 'FAIL'}: {label}: bind "
                  f"{'allowed' if bound else 'denied'}")
            if not passed:
                failures.append((label, "bind"))
            if bound and allowed:
                try:
                    sock.listen(1)
                    print(f"PASS: {label}: listen allowed")
                except OSError as exc:
                    if exc.errno != errno.EACCES:
                        raise
                    print(f"FAIL: {label}: listen denied")
                    failures.append((label, "listen"))
    if failures:
        raise SystemExit(f"Unexpected socket policy results: {failures}")


if __name__ == "__main__":
    main()
