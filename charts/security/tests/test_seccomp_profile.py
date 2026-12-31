"""Validate enforcing multi-arch SeccompProfile rendering and apps alignment.

Requires Helm and PyYAML.
"""

import ctypes
import ctypes.util
import subprocess
import unittest
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[3]
SPO_SECCOMP_API_VERSION = "security-profiles-operator.x-k8s.io/v1"
EXPECTED_PROFILE_NAME = "notebook"
EXPECTED_LOCALHOST_PROFILE = f"operator/{EXPECTED_PROFILE_NAME}.json"

SPO_SPEC_KEYS = {
    "architectures",
    "baseProfileName",
    "defaultAction",
    "flags",
    "listenerMetadata",
    "listenerPath",
    "state",
    "syscalls",
}
SPO_SYSCALL_KEYS = {"action", "args", "errnoRet", "names"}
SPO_ARG_KEYS = {"index", "op", "value", "valueTwo"}
SPO_ACTIONS = {
    "SCMP_ACT_KILL",
    "SCMP_ACT_KILL_PROCESS",
    "SCMP_ACT_KILL_THREAD",
    "SCMP_ACT_TRAP",
    "SCMP_ACT_ERRNO",
    "SCMP_ACT_TRACE",
    "SCMP_ACT_ALLOW",
    "SCMP_ACT_LOG",
    "SCMP_ACT_NOTIFY",
}
SPO_OPS = {
    "SCMP_CMP_NE",
    "SCMP_CMP_LT",
    "SCMP_CMP_LE",
    "SCMP_CMP_EQ",
    "SCMP_CMP_GE",
    "SCMP_CMP_GT",
    "SCMP_CMP_MASKED_EQ",
}

DANGEROUS_BLOCKED_SYSCALLS = (
    "add_key",
    "adjtimex",
    "bpf",
    "clock_adjtime",
    "clock_adjtime64",
    "delete_module",
    "fanotify_init",
    "fanotify_mark",
    "finit_module",
    "init_module",
    "io_uring_enter",
    "io_uring_register",
    "io_uring_setup",
    "kexec_file_load",
    "kexec_load",
    "keyctl",
    "memfd_secret",
    "modify_ldt",
    "name_to_handle_at",
    "open_by_handle_at",
    "perf_event_open",
    "pidfd_getfd",
    "ptrace",
    "reboot",
    "remap_file_pages",
    "request_key",
    "setdomainname",
    "socketcall",
    "swapoff",
    "swapon",
    "userfaultfd",
)

REQUIRED_ALLOWED_SYSCALLS = (
    # Unprivileged Apptainer user/mount/UTS namespace syscalls
    "chroot",
    "clone",
    "clone3",
    "mount",
    "pivot_root",
    "sethostname",
    "setns",
    "umount2",
    "unshare",
    # Core container, Jupyter, desktop (Xvfb/IceWM/PipeWire), and Slurm syscalls
    "accept4",
    "arch_prctl",
    "bind",
    "brk",
    "close",
    "connect",
    "epoll_create1",
    "epoll_ctl",
    "epoll_pwait",
    "epoll_wait",
    "eventfd2",
    "execve",
    "exit_group",
    "fcntl",
    "fstat",
    "futex",
    "getdents64",
    "getrandom",
    "inotify_init1",
    "listen",
    "memfd_create",
    "mmap",
    "mprotect",
    "munmap",
    "newfstatat",
    "openat",
    "pidfd_open",
    "pipe2",
    "poll",
    "prctl",
    "pread64",
    "pwrite64",
    "read",
    "recvmsg",
    "rt_sigaction",
    "rt_sigprocmask",
    "seccomp",
    "sendmsg",
    "set_robust_list",
    "set_tid_address",
    "statx",
    "wait4",
    "write",
    "writev",
)


def run_helm_template(chart, *extra_args):
    return subprocess.run(
        ["helm", "template", "test-release", str(ROOT / chart), *extra_args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def render_security(*extra_args):
    res = run_helm_template("charts/security", *extra_args)
    if res.returncode != 0:
        raise AssertionError(f"helm template charts/security failed:\n{res.stderr}")
    return [obj for obj in yaml.safe_load_all(res.stdout) if obj]


def seccomp_profile(objects):
    profiles = [obj for obj in objects if obj.get("kind") == "SeccompProfile"]
    if len(profiles) > 1:
        raise AssertionError(f"expected at most 1 SeccompProfile, got {len(profiles)}")
    return profiles[0] if profiles else None


def eval_arg(arg_spec, actual_value):
    op = arg_spec["op"]
    val = int(arg_spec.get("value", 0))
    val2 = int(arg_spec.get("valueTwo", 0))
    if op == "SCMP_CMP_EQ":
        return actual_value == val
    if op == "SCMP_CMP_NE":
        return actual_value != val
    if op == "SCMP_CMP_LT":
        return actual_value < val
    if op == "SCMP_CMP_LE":
        return actual_value <= val
    if op == "SCMP_CMP_GT":
        return actual_value > val
    if op == "SCMP_CMP_GE":
        return actual_value >= val
    if op == "SCMP_CMP_MASKED_EQ":
        return (actual_value & val) == val2
    raise AssertionError(f"unsupported op: {op}")


def matches_allow_rule(syscalls, name, argv):
    for rule in syscalls:
        if rule["action"] != "SCMP_ACT_ALLOW":
            continue
        if name not in rule["names"]:
            continue
        args = rule.get("args", [])
        if all(eval_arg(a, argv[a["index"]]) for a in args):
            return True
    return False


class SeccompProfileTests(unittest.TestCase):
    def test_disabled_by_default(self):
        self.assertIsNone(seccomp_profile(render_security()))
        self.assertIsNone(
            seccomp_profile(render_security("--set", "enableComponent.seccomp=false"))
        )

    def test_enforcing_multi_arch_defaults_and_spo_v1_schema(self):
        profile = seccomp_profile(render_security("--set", "enableComponent.seccomp=true"))
        self.assertIsNotNone(profile)
        self.assertEqual(profile["apiVersion"], SPO_SECCOMP_API_VERSION)
        self.assertEqual(profile["kind"], "SeccompProfile")
        self.assertEqual(profile["metadata"]["name"], EXPECTED_PROFILE_NAME)

        spec = profile["spec"]
        self.assertTrue(
            set(spec.keys()).issubset(SPO_SPEC_KEYS),
            f"Unsupported SPO v1 spec fields: {set(spec.keys()) - SPO_SPEC_KEYS}",
        )
        # Enforcing by default (never SCMP_ACT_LOG by default).
        self.assertEqual(spec["defaultAction"], "SCMP_ACT_ERRNO")
        self.assertNotEqual(spec["defaultAction"], "SCMP_ACT_LOG")

        # Explicit multi-arch declaration without duplicates.
        archs = spec["architectures"]
        self.assertEqual(len(archs), len(set(archs)))
        self.assertIn("SCMP_ARCH_X86_64", archs)
        self.assertIn("SCMP_ARCH_AARCH64", archs)

        # Strict SPO v1 syscall & arg schema checks.
        for rule in spec["syscalls"]:
            self.assertTrue(
                set(rule.keys()).issubset(SPO_SYSCALL_KEYS),
                f"Unsupported SPO v1 syscall fields: {set(rule.keys()) - SPO_SYSCALL_KEYS}",
            )
            self.assertIn(rule["action"], SPO_ACTIONS)
            names = rule["names"]
            self.assertGreaterEqual(len(names), 1)
            self.assertEqual(len(names), len(set(names)), "duplicate syscall names in rule")
            if "errnoRet" in rule:
                self.assertIsInstance(rule["errnoRet"], int)
                self.assertGreaterEqual(rule["errnoRet"], 0)
                self.assertLessEqual(rule["errnoRet"], 4095)
            args = rule.get("args", [])
            self.assertLessEqual(len(args), 6)
            for arg in args:
                self.assertTrue(
                    set(arg.keys()).issubset(SPO_ARG_KEYS),
                    f"Unsupported SPO v1 arg fields: {set(arg.keys()) - SPO_ARG_KEYS}",
                )
                self.assertIn(arg["op"], SPO_OPS)
                self.assertIsInstance(arg["index"], int)
                self.assertGreaterEqual(arg["index"], 0)
                self.assertLessEqual(arg["index"], 5)
                if "value" in arg:
                    self.assertGreaterEqual(arg["value"], 0)
                if "valueTwo" in arg:
                    self.assertGreaterEqual(arg["valueTwo"], 0)

    def test_dangerous_syscalls_are_blocked_and_socketcall_explicitly_denied(self):
        profile = seccomp_profile(render_security("--set", "enableComponent.seccomp=true"))
        syscalls = profile["spec"]["syscalls"]

        allowed_names = {
            name
            for rule in syscalls
            if rule["action"] == "SCMP_ACT_ALLOW"
            for name in rule["names"]
        }
        for dangerous in DANGEROUS_BLOCKED_SYSCALLS:
            self.assertNotIn(
                dangerous,
                allowed_names,
                f"Dangerous syscall {dangerous!r} must not be allowed",
            )

        socketcall_rules = [r for r in syscalls if "socketcall" in r["names"]]
        self.assertEqual(len(socketcall_rules), 1)
        self.assertEqual(socketcall_rules[0]["action"], "SCMP_ACT_ERRNO")
        self.assertEqual(socketcall_rules[0]["errnoRet"], 38)  # ENOSYS

    def test_required_apptainer_and_jupyter_syscalls_are_allowed(self):
        profile = seccomp_profile(render_security("--set", "enableComponent.seccomp=true"))
        syscalls = profile["spec"]["syscalls"]

        unconditional_allowed = {
            name
            for rule in syscalls
            if rule["action"] == "SCMP_ACT_ALLOW" and not rule.get("args")
            for name in rule["names"]
        }
        for required in REQUIRED_ALLOWED_SYSCALLS:
            self.assertIn(
                required,
                unconditional_allowed,
                f"Required Apptainer/Jupyter syscall {required!r} is missing",
            )

    def test_socket_socketpair_and_tiocsti_ioctl_argument_filters(self):
        profile = seccomp_profile(render_security("--set", "enableComponent.seccomp=true"))
        syscalls = profile["spec"]["syscalls"]

        # socket, socketpair, and ioctl must never be unconditionally allowed.
        unconditional_allowed = {
            name
            for rule in syscalls
            if rule["action"] == "SCMP_ACT_ALLOW" and not rule.get("args")
            for name in rule["names"]
        }
        for filtered in ("socket", "socketpair", "ioctl"):
            self.assertNotIn(filtered, unconditional_allowed)

        # Allowed sockets (including SOCK_NONBLOCK=0o4000 | SOCK_CLOEXEC=0o2000000).
        flags = 0o2004000
        for domain, sock_type, proto in (
            (1, 1, 0),            # AF_UNIX SOCK_STREAM
            (1, 2 | flags, 0),    # AF_UNIX SOCK_DGRAM | flags
            (1, 5, 0),            # AF_UNIX SOCK_SEQPACKET
            (2, 1, 0),            # AF_INET SOCK_STREAM
            (2, 1 | flags, 0),    # AF_INET SOCK_STREAM | flags
            (2, 2 | flags, 0),    # AF_INET SOCK_DGRAM | flags
            (10, 1 | flags, 0),   # AF_INET6 SOCK_STREAM | flags
            (10, 2 | flags, 0),   # AF_INET6 SOCK_DGRAM | flags
            (16, 3, 0),           # AF_NETLINK NETLINK_ROUTE
            (16, 2, 4),           # AF_NETLINK NETLINK_SOCK_DIAG
            (16, 2, 15),          # AF_NETLINK NETLINK_KOBJECT_UEVENT
        ):
            self.assertTrue(
                matches_allow_rule(syscalls, "socket", [domain, sock_type, proto]),
                f"Expected socket({domain}, {sock_type}, {proto}) to be allowed",
            )

        # Denied sockets.
        for label, domain, sock_type, proto in (
            ("AF_PACKET", 17, 3, 0),
            ("AF_INET_RAW", 2, 3, 1),
            ("AF_INET_RAW_FLAGS", 2, 3 | flags, 1),
            ("AF_INET6_RAW", 10, 3, 58),
            ("NETLINK_NETFILTER", 16, 3, 12),
            ("NETLINK_XFRM", 16, 3, 6),
            ("NETLINK_AUDIT", 16, 3, 9),
            ("AF_ALG", 38, 5, 0),
            ("AF_VSOCK", 40, 1, 0),
            ("AF_TIPC", 30, 4, 0),
            ("AF_CAN", 29, 3, 1),
        ):
            self.assertFalse(
                matches_allow_rule(syscalls, "socket", [domain, sock_type, proto]),
                f"Expected {label} socket to be denied",
            )

        # socketpair: AF_UNIX only.
        self.assertTrue(matches_allow_rule(syscalls, "socketpair", [1, 1, 0]))
        for domain in (2, 10, 16, 17):
            self.assertFalse(matches_allow_rule(syscalls, "socketpair", [domain, 1, 0]))

        # ioctl: 32 per-bit masks block TIOCSTI (0x5412) regardless of upper 32 bits.
        ioctl_rules = [r for r in syscalls if "ioctl" in r["names"]]
        self.assertEqual(len(ioctl_rules), 32)
        tiocsti = 0x5412
        for blocked_req in (tiocsti, 0x100000000 | tiocsti, 0xFFFFFFFF00000000 | tiocsti):
            self.assertFalse(
                matches_allow_rule(syscalls, "ioctl", [0, blocked_req]),
                f"Expected ioctl({hex(blocked_req)}) to be denied",
            )
        # Valid ioctls (including sign-extended 32-bit values and every 1-bit flip from TIOCSTI) succeed.
        fionread = 0x541B
        for allowed_req in (fionread, 0xFFFFFFFF00000000 | fionread):
            self.assertTrue(
                matches_allow_rule(syscalls, "ioctl", [0, allowed_req]),
                f"Expected ioctl({hex(allowed_req)}) to be allowed",
            )
        for bit in range(32):
            flipped = tiocsti ^ (1 << bit)
            self.assertTrue(
                matches_allow_rule(syscalls, "ioctl", [0, flipped]),
                f"Expected ioctl({hex(flipped)}) (bit {bit} flipped) to be allowed",
            )

    def test_optional_log_only_mode_overrides_default_action(self):
        profile = seccomp_profile(
            render_security(
                "--set", "enableComponent.seccomp=true",
                "--set", "enableComponent.seccompLogOnly=true",
            )
        )
        self.assertEqual(profile["spec"]["defaultAction"], "SCMP_ACT_LOG")
        socketcall_rules = [
            r for r in profile["spec"]["syscalls"] if "socketcall" in r["names"]
        ]
        self.assertEqual(len(socketcall_rules), 1)
        self.assertEqual(socketcall_rules[0]["action"], "SCMP_ACT_ERRNO")
        self.assertEqual(socketcall_rules[0]["errnoRet"], 38)

    def test_strict_boolean_validation_in_security_chart(self):
        invalid_cases = (
            ("--set-string", "enableComponent.seccomp=false"),
            ("--set-string", "enableComponent.seccomp=true"),
            ("--set", "enableComponent.seccomp=1"),
            ("--set", "enableComponent.seccomp=0"),
            ("--set-json", "enableComponent.seccomp=[]"),
            ("--set-json", "enableComponent.seccomp={}"),
            ("--set", "enableComponent.seccomp=true", "--set-string", "enableComponent.seccompLogOnly=false"),
            ("--set", "enableComponent.seccomp=true", "--set-string", "enableComponent.seccompLogOnly=true"),
            ("--set", "enableComponent.seccomp=true", "--set", "enableComponent.seccompLogOnly=1"),
            ("--set", "enableComponent.seccomp=true", "--set", "enableComponent.seccompLogOnly=0"),
            ("--set", "enableComponent.seccomp=true", "--set-json", "enableComponent.seccompLogOnly=[]"),
            ("--set", "enableComponent.seccomp=false", "--set-string", "enableComponent.seccompLogOnly=false"),
        )
        for args in invalid_cases:
            res = run_helm_template("charts/security", *args)
            self.assertNotEqual(
                res.returncode,
                0,
                f"charts/security must reject non-boolean seccomp args: {args}",
            )
            self.assertIn("must be a boolean", res.stderr)

        # Helm drops keys set to null during values coalescing; verify both flags fail closed.
        self.assertIsNone(
            seccomp_profile(render_security("--set", "enableComponent.seccomp=null"))
        )
        null_log_only = seccomp_profile(
            render_security(
                "--set", "enableComponent.seccomp=true",
                "--set", "enableComponent.seccompLogOnly=null",
            )
        )
        self.assertEqual(null_log_only["spec"]["defaultAction"], "SCMP_ACT_ERRNO")

    def test_apps_alignment_and_strict_boolean_validation(self):
        ex = ROOT / "examples/openstack-magnum"
        base_args = [
            "-n", "argo",
            "-f", str(ex / "config.yaml"),
            "-f", str(ex / "org.yaml"),
            "-f", str(ex / "server.yaml"),
            "-f", str(ex / "alerts.yaml"),
        ]

        # 1. Profile name alignment between charts/security and charts/apps jupyter.yml.
        res = run_helm_template("charts/apps", *base_args, "--set", "security.seccomp=true")
        self.assertEqual(res.returncode, 0, res.stderr)
        docs = [d for d in yaml.safe_load_all(res.stdout) if d]

        sec_app = next(d for d in docs if d["metadata"]["name"] == "security")
        sec_src = next(
            s for s in sec_app["spec"]["sources"] if s.get("path") == "charts/security"
        )
        sec_vals = yaml.safe_load(sec_src["helm"]["values"])
        self.assertIs(sec_vals["enableComponent"]["seccomp"], True)

        spo_src = next(
            s for s in sec_app["spec"]["sources"] if s.get("path") == "deploy/helm"
        )
        self.assertIn("security-profiles-operator", spo_src["repoURL"])

        jh_app = next(d for d in docs if d["metadata"]["name"] == "jupyter")
        jh_src = next(
            s for s in jh_app["spec"]["sources"] if s.get("path") == "charts/jupyter"
        )
        jh_vals = yaml.safe_load(jh_src["helm"]["values"])
        profile_list = jh_vals["jupyterhub"]["singleuser"]["profileList"]
        self.assertGreater(len(profile_list), 0)
        for item in profile_list:
            sc = item["kubespawner_override"]["extra_container_config"]["securityContext"]
            self.assertEqual(
                sc["seccompProfile"],
                {
                    "type": "Localhost",
                    "localhostProfile": EXPECTED_LOCALHOST_PROFILE,
                },
            )
            self.assertNotEqual(
                sc["seccompProfile"]["localhostProfile"],
                "operator/log.json",
            )

        # Verify charts/security rendered profile name matches the exact localhostProfile path.
        rendered_profile = seccomp_profile(
            render_security("--set", "enableComponent.seccomp=true")
        )
        self.assertEqual(
            f"operator/{rendered_profile['metadata']['name']}.json",
            EXPECTED_LOCALHOST_PROFILE,
        )

        # 2. Strict boolean rejection in charts/apps.
        for bad_args in (
            ("--set-string", "security.seccomp=false"),
            ("--set-string", "security.seccomp=true"),
            ("--set", "security.seccomp=1"),
            ("--set", "security.seccomp=true", "--set-string", "security.seccompLogOnly=false"),
            ("--set", "security.seccomp=false", "--set-string", "security.seccompLogOnly=false"),
        ):
            bad = run_helm_template("charts/apps", *base_args, *bad_args)
            self.assertNotEqual(
                bad.returncode,
                0,
                f"charts/apps must reject non-boolean seccomp args: {bad_args}",
            )
            self.assertIn("must be a boolean", bad.stderr)

        # 3. seccompLogOnly=true alone must not enable the security Application or attach seccomp.
        only_log = run_helm_template(
            "charts/apps",
            *base_args,
            "--set", "security.glycinSandbox=false",
            "--set", "security.cryptnono=false",
            "--set", "security.DNSFilter=false",
            "--set", "security.appArmor=false",
            "--set", "security.cudaUnixSockets=false",
            "--set", "security.matlabUnixSockets=false",
            "--set", "security.seccomp=false",
            "--set", "security.seccompLogOnly=true",
            "--set", "security.logging=false",
            "--set", "security.netpol=false",
            "--set", "security.dropCapabilities=false",
        )
        self.assertEqual(only_log.returncode, 0, only_log.stderr)
        only_log_docs = [d for d in yaml.safe_load_all(only_log.stdout) if d]
        self.assertNotIn("security", {d["metadata"]["name"] for d in only_log_docs})
        jh_only_log = next(d for d in only_log_docs if d["metadata"]["name"] == "jupyter")
        jh_only_log_vals = yaml.safe_load(
            next(s["helm"]["values"] for s in jh_only_log["spec"]["sources"] if s.get("path") == "charts/jupyter")
        )
        for item in jh_only_log_vals["jupyterhub"]["singleuser"]["profileList"]:
            sc = item["kubespawner_override"]["extra_container_config"]["securityContext"]
            self.assertNotIn("seccompProfile", sc)

    def test_libseccomp_compiles_multi_arch_profile_cleanly(self):
        lib_path = ctypes.util.find_library("seccomp")
        if not lib_path:
            self.skipTest("libseccomp shared library not installed on test host")

        lib = ctypes.CDLL(lib_path)
        lib.seccomp_init.argtypes = [ctypes.c_uint32]
        lib.seccomp_init.restype = ctypes.c_void_p
        lib.seccomp_release.argtypes = [ctypes.c_void_p]
        lib.seccomp_arch_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        lib.seccomp_arch_add.restype = ctypes.c_int
        lib.seccomp_arch_resolve_name.argtypes = [ctypes.c_char_p]
        lib.seccomp_arch_resolve_name.restype = ctypes.c_uint32
        lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
        lib.seccomp_syscall_resolve_name.restype = ctypes.c_int

        class ScmpArgCmp(ctypes.Structure):
            _fields_ = [
                ("arg", ctypes.c_uint),
                ("op", ctypes.c_int),
                ("datum_a", ctypes.c_uint64),
                ("datum_b", ctypes.c_uint64),
            ]

        lib.seccomp_rule_add_array.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_int,
            ctypes.c_uint,
            ctypes.POINTER(ScmpArgCmp),
        ]
        lib.seccomp_rule_add_array.restype = ctypes.c_int

        act_errno = lambda err: 0x00050000 | (err & 0xFFFF)
        act_allow = 0x7FFF0000
        ops = {
            "SCMP_CMP_NE": 1,
            "SCMP_CMP_LT": 2,
            "SCMP_CMP_LE": 3,
            "SCMP_CMP_EQ": 4,
            "SCMP_CMP_GE": 5,
            "SCMP_CMP_GT": 6,
            "SCMP_CMP_MASKED_EQ": 7,
        }
        arch_names = {
            "SCMP_ARCH_X86_64": b"x86_64",
            "SCMP_ARCH_AARCH64": b"aarch64",
        }

        profile = seccomp_profile(render_security("--set", "enableComponent.seccomp=true"))
        ctx = lib.seccomp_init(act_errno(1))
        self.assertTrue(ctx, "seccomp_init failed")
        try:
            for arch in profile["spec"]["architectures"]:
                token = lib.seccomp_arch_resolve_name(arch_names[arch])
                self.assertNotEqual(token, 0, f"failed to resolve arch {arch}")
                rc = lib.seccomp_arch_add(ctx, token)
                # 0 = added, -17 (-EEXIST) = native arch already present
                self.assertIn(rc, (0, -17), f"seccomp_arch_add({arch}) failed with rc={rc}")

            for rule in profile["spec"]["syscalls"]:
                if rule["action"] == "SCMP_ACT_ALLOW":
                    action = act_allow
                else:
                    action = act_errno(rule.get("errnoRet", 1))
                args = rule.get("args", [])
                arr = (ScmpArgCmp * len(args))(
                    *[
                        ScmpArgCmp(
                            a["index"],
                            ops[a["op"]],
                            a.get("value", 0),
                            a.get("valueTwo", 0),
                        )
                        for a in args
                    ]
                )
                for name in rule["names"]:
                    nr = lib.seccomp_syscall_resolve_name(name.encode())
                    if nr == -1:
                        continue
                    rc = lib.seccomp_rule_add_array(
                        ctx, action, nr, len(args), arr if args else None
                    )
                    self.assertEqual(
                        rc, 0, f"seccomp_rule_add_array failed for {name} (nr={nr}): rc={rc}"
                    )
        finally:
            lib.seccomp_release(ctx)


if __name__ == "__main__":
    unittest.main()
