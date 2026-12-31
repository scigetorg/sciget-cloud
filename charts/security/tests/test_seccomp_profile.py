"""Validate enforcing multi-arch SeccompProfile rendering, BPF evaluation,
SPO v1.1.2 OpenAPIv3 schema compliance, staged migration, and apps alignment.

Requires Helm and PyYAML.
"""

import ctypes
import ctypes.util
import errno
import hashlib
import json
import os
import re
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[3]
SPO_SECCOMP_API_VERSION = "security-profiles-operator.x-k8s.io/v1"
EXPECTED_PROFILE_NAME = "notebook"
LEGACY_PROFILE_NAME = "log"

# Canonical SHA-256 over the normalized 43 syscall rules (comment keys stripped,
# JSON sort_keys=True, separators=(",", ":")) from
# scidesktop/deploy/seccomp-apptainer.json. Any accidental syscall addition,
# removal, or argument-filter drift fails immediately.
CANONICAL_SYSCALLS_SHA256 = (
    "606e1d2eda626f52b4c6c8c3c5fb9f42b6b02e04419e3b5c4901f85753875ad3"
)

# Focused OpenAPIv3 schema subset derived from pinned upstream
# kubernetes-sigs/security-profiles-operator@62d0e5b818e461e1c9772f4938501699be5d3cb6
# (v1.1.2), deploy/helm/crds/crds.yaml (seccompprofiles.security-profiles-operator.x-k8s.io),
# covering the rendered SeccompProfile fields, enums, list-type constraints, and CEL rules.
SPO_V1_1_2_SECCOMP_OPENAPI_SCHEMA = {
    "type": "object",
    "required": ["spec"],
    "properties": {
        "apiVersion": {"type": "string"},
        "kind": {"type": "string"},
        "metadata": {"type": "object"},
        "spec": {
            "type": "object",
            "required": ["defaultAction"],
            "properties": {
                "architectures": {
                    "type": "array",
                    "x-kubernetes-list-type": "set",
                    "items": {
                        "type": "string",
                        "enum": [
                            "SCMP_ARCH_NATIVE",
                            "SCMP_ARCH_X86",
                            "SCMP_ARCH_X86_64",
                            "SCMP_ARCH_X32",
                            "SCMP_ARCH_ARM",
                            "SCMP_ARCH_AARCH64",
                            "SCMP_ARCH_MIPS",
                            "SCMP_ARCH_MIPS64",
                            "SCMP_ARCH_MIPS64N32",
                            "SCMP_ARCH_MIPSEL",
                            "SCMP_ARCH_MIPSEL64",
                            "SCMP_ARCH_MIPSEL64N32",
                            "SCMP_ARCH_PPC",
                            "SCMP_ARCH_PPC64",
                            "SCMP_ARCH_PPC64LE",
                            "SCMP_ARCH_S390",
                            "SCMP_ARCH_S390X",
                            "SCMP_ARCH_PARISC",
                            "SCMP_ARCH_PARISC64",
                            "SCMP_ARCH_RISCV64",
                            "SCMP_ARCH_LOONGARCH64",
                            "SCMP_ARCH_M68K",
                            "SCMP_ARCH_SH",
                            "SCMP_ARCH_SHEB",
                        ],
                    },
                },
                "baseProfileName": {
                    "type": "string",
                    "pattern": r"^(|oci://.*|[a-z0-9]([-a-z0-9]*[a-z0-9])?([.][a-z0-9]([-a-z0-9]*[a-z0-9])?)*)$",
                },
                "defaultAction": {
                    "type": "string",
                    "enum": [
                        "SCMP_ACT_KILL",
                        "SCMP_ACT_KILL_PROCESS",
                        "SCMP_ACT_KILL_THREAD",
                        "SCMP_ACT_TRAP",
                        "SCMP_ACT_ERRNO",
                        "SCMP_ACT_TRACE",
                        "SCMP_ACT_ALLOW",
                        "SCMP_ACT_LOG",
                        "SCMP_ACT_NOTIFY",
                    ],
                },
                "flags": {
                    "type": "array",
                    "x-kubernetes-list-type": "set",
                    "items": {
                        "type": "string",
                        "enum": [
                            "SECCOMP_FILTER_FLAG_TSYNC",
                            "SECCOMP_FILTER_FLAG_LOG",
                            "SECCOMP_FILTER_FLAG_SPEC_ALLOW",
                            "SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV",
                        ],
                    },
                },
                "listenerMetadata": {"type": "string"},
                "listenerPath": {
                    "type": "string",
                    "maxLength": 107,
                    "pattern": r"^/var/run/security-profiles-operator/([a-zA-Z0-9_\-][a-zA-Z0-9_\-.]*|[.][a-zA-Z0-9_\-][a-zA-Z0-9_\-.]*|[.][.][a-zA-Z0-9_\-.]+)$",
                },
                "state": {
                    "type": "string",
                    "enum": ["Enabled", "Disabled"],
                },
                "syscalls": {
                    "type": "array",
                    "x-kubernetes-list-type": "atomic",
                    "items": {
                        "type": "object",
                        "required": ["action", "names"],
                        "properties": {
                            "action": {
                                "type": "string",
                                "enum": [
                                    "SCMP_ACT_KILL",
                                    "SCMP_ACT_KILL_PROCESS",
                                    "SCMP_ACT_KILL_THREAD",
                                    "SCMP_ACT_TRAP",
                                    "SCMP_ACT_ERRNO",
                                    "SCMP_ACT_TRACE",
                                    "SCMP_ACT_ALLOW",
                                    "SCMP_ACT_LOG",
                                    "SCMP_ACT_NOTIFY",
                                ],
                            },
                            "args": {
                                "type": "array",
                                "maxItems": 6,
                                "x-kubernetes-list-type": "atomic",
                                "items": {
                                    "type": "object",
                                    "required": ["index", "op"],
                                    "properties": {
                                        "index": {
                                            "type": "integer",
                                            "minimum": 0,
                                            "maximum": 5,
                                        },
                                        "op": {
                                            "type": "string",
                                            "enum": [
                                                "SCMP_CMP_NE",
                                                "SCMP_CMP_LT",
                                                "SCMP_CMP_LE",
                                                "SCMP_CMP_EQ",
                                                "SCMP_CMP_GE",
                                                "SCMP_CMP_GT",
                                                "SCMP_CMP_MASKED_EQ",
                                            ],
                                        },
                                        "value": {
                                            "type": "integer",
                                            "minimum": 0,
                                        },
                                        "valueTwo": {
                                            "type": "integer",
                                            "minimum": 0,
                                        },
                                    },
                                },
                            },
                            "errnoRet": {
                                "type": "integer",
                                "minimum": 0,
                                "maximum": 4095,
                            },
                            "names": {
                                "type": "array",
                                "minItems": 1,
                                "x-kubernetes-list-type": "set",
                                "items": {"type": "string"},
                            },
                        },
                    },
                },
            },
        },
    },
}

PERMISSIVE_ACTIONS = {
    "SCMP_ACT_ALLOW",
    "SCMP_ACT_LOG",
    "SCMP_ACT_TRACE",
    "SCMP_ACT_NOTIFY",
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

# Linux <linux/audit.h> and <linux/seccomp.h> constants for BPF evaluation.
AUDIT_ARCH_I386 = 0x40000003
AUDIT_ARCH_X86_64 = 0xC000003E
AUDIT_ARCH_AARCH64 = 0xC00000B7

SECCOMP_RET_KILL_THREAD = 0x00000000
SECCOMP_RET_ERRNO = 0x00050000
SECCOMP_RET_ERRNO_EPERM = SECCOMP_RET_ERRNO | errno.EPERM
SECCOMP_RET_LOG = 0x7FFC0000
SECCOMP_RET_ALLOW = 0x7FFF0000


def validate_openapi(value, schema, path="$"):
    """Validate a YAML/JSON object strictly against an OpenAPIv3 CRD schema."""
    expected_type = schema.get("type")
    if expected_type == "object":
        if not isinstance(value, dict):
            raise AssertionError(f"{path}: expected object, got {type(value).__name__}")
        for req in schema.get("required", ()):
            if req not in value:
                raise AssertionError(f"{path}: missing required key {req!r}")
        props = schema.get("properties")
        if props is not None:
            unknown = set(value.keys()) - set(props.keys())
            if unknown:
                raise AssertionError(f"{path}: unknown properties not in SPO v1.1.2 CRD: {sorted(unknown)}")
            for k, v in value.items():
                validate_openapi(v, props[k], f"{path}.{k}")
    elif expected_type == "array":
        if not isinstance(value, list):
            raise AssertionError(f"{path}: expected array, got {type(value).__name__}")
        if "minItems" in schema and len(value) < schema["minItems"]:
            raise AssertionError(f"{path}: len {len(value)} < minItems {schema['minItems']}")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            raise AssertionError(f"{path}: len {len(value)} > maxItems {schema['maxItems']}")
        if schema.get("x-kubernetes-list-type") == "set":
            if len(value) != len(set(value)):
                raise AssertionError(f"{path}: duplicate entries in set list")
        item_schema = schema["items"]
        for idx, item in enumerate(value):
            validate_openapi(item, item_schema, f"{path}[{idx}]")
    elif expected_type == "string":
        if not isinstance(value, str):
            raise AssertionError(f"{path}: expected string, got {type(value).__name__}")
        if "enum" in schema and value not in schema["enum"]:
            raise AssertionError(f"{path}: {value!r} not in enum {schema['enum']}")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            raise AssertionError(f"{path}: len {len(value)} > maxLength {schema['maxLength']}")
        if "pattern" in schema and not re.match(schema["pattern"], value):
            raise AssertionError(f"{path}: {value!r} does not match {schema['pattern']}")
    elif expected_type == "integer":
        if not isinstance(value, int) or isinstance(value, bool):
            raise AssertionError(f"{path}: expected integer, got {type(value).__name__}")
        if "minimum" in schema and value < schema["minimum"]:
            raise AssertionError(f"{path}: {value} < minimum {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            raise AssertionError(f"{path}: {value} > maximum {schema['maximum']}")

    # XValidation CEL rule in SPO v1.1.2 CRD: defaultAction != SCMP_ACT_NOTIFY.
    if path == "$.spec" and value.get("defaultAction") == "SCMP_ACT_NOTIFY":
        raise AssertionError("$.spec.defaultAction: SCMP_ACT_NOTIFY is disallowed")


def eval_cbpf(bytecode, arch, nr, args=()):
    """Execute a Linux classic BPF (struct sock_filter[]) seccomp program."""
    if len(bytecode) % 8 != 0:
        raise AssertionError(f"invalid BPF bytecode length: {len(bytecode)}")
    insns = [
        struct.unpack_from("<HBBI", bytecode, offset)
        for offset in range(0, len(bytecode), 8)
    ]
    padded = list(args) + [0] * (6 - len(args))
    seccomp_data = struct.pack("<IIQ6Q", nr & 0xFFFFFFFF, arch & 0xFFFFFFFF, 0, *padded[:6])

    reg_a = 0
    reg_x = 0
    mem = [0] * 16
    pc = 0
    steps = 0
    max_steps = len(insns) + 16

    while pc < len(insns):
        steps += 1
        if steps > max_steps:
            raise AssertionError("BPF execution exceeded instruction limit")
        code, jt, jf, k = insns[pc]
        pc += 1
        cls = code & 0x07

        if cls == 0x00:  # BPF_LD
            mode = code & 0xE0
            size = code & 0x18
            if mode == 0x20 and size == 0x00:  # BPF_W | BPF_ABS
                reg_a = struct.unpack_from("<I", seccomp_data, k)[0]
            elif mode == 0x00:  # BPF_IMM
                reg_a = k
            elif mode == 0x60:  # BPF_MEM
                reg_a = mem[k]
            else:
                raise AssertionError(f"unsupported BPF_LD opcode: {hex(code)}")
        elif cls == 0x01:  # BPF_LDX
            mode = code & 0xE0
            if mode == 0x00:  # BPF_IMM
                reg_x = k
            elif mode == 0x60:  # BPF_MEM
                reg_x = mem[k]
            else:
                raise AssertionError(f"unsupported BPF_LDX opcode: {hex(code)}")
        elif cls == 0x02:  # BPF_ST
            mem[k] = reg_a
        elif cls == 0x03:  # BPF_STX
            mem[k] = reg_x
        elif cls == 0x04:  # BPF_ALU
            op = code & 0xF0
            val = reg_x if (code & 0x08) else k
            if op == 0x00:
                reg_a = (reg_a + val) & 0xFFFFFFFF
            elif op == 0x10:
                reg_a = (reg_a - val) & 0xFFFFFFFF
            elif op == 0x20:
                reg_a = (reg_a * val) & 0xFFFFFFFF
            elif op == 0x30:
                reg_a = (reg_a // val) & 0xFFFFFFFF
            elif op == 0x40:
                reg_a = (reg_a | val) & 0xFFFFFFFF
            elif op == 0x50:
                reg_a = (reg_a & val) & 0xFFFFFFFF
            elif op == 0x60:
                reg_a = (reg_a << val) & 0xFFFFFFFF
            elif op == 0x70:
                reg_a = (reg_a >> val) & 0xFFFFFFFF
            elif op == 0x80:
                reg_a = (-reg_a) & 0xFFFFFFFF
            elif op == 0x90:
                reg_a = (reg_a % val) & 0xFFFFFFFF
            elif op == 0xA0:
                reg_a = (reg_a ^ val) & 0xFFFFFFFF
            else:
                raise AssertionError(f"unsupported BPF_ALU opcode: {hex(code)}")
        elif cls == 0x05:  # BPF_JMP
            op = code & 0xF0
            val = reg_x if (code & 0x08) else k
            if op == 0x00:  # BPF_JA
                pc += k
            elif op == 0x10:  # BPF_JEQ
                pc += jt if reg_a == val else jf
            elif op == 0x20:  # BPF_JGT
                pc += jt if reg_a > val else jf
            elif op == 0x30:  # BPF_JGE
                pc += jt if reg_a >= val else jf
            elif op == 0x40:  # BPF_JSET
                pc += jt if (reg_a & val) != 0 else jf
            else:
                raise AssertionError(f"unsupported BPF_JMP opcode: {hex(code)}")
        elif cls == 0x06:  # BPF_RET
            src = code & 0x18
            if src == 0x00:  # BPF_K
                return k
            if src == 0x10:  # BPF_A
                return reg_a
            raise AssertionError(f"unsupported BPF_RET opcode: {hex(code)}")
        elif cls == 0x07:  # BPF_MISC
            if code == 0x07:  # BPF_TAX
                reg_x = reg_a
            elif code == 0x87:  # BPF_TXA
                reg_a = reg_x
            else:
                raise AssertionError(f"unsupported BPF_MISC opcode: {hex(code)}")
        else:
            raise AssertionError(f"unsupported BPF class: {hex(code)}")

    raise AssertionError("BPF program exited without BPF_RET")


def compile_profile_to_bpf(profile):
    """Compile a rendered SPO SeccompProfile with libseccomp and export raw cBPF."""
    lib_path = ctypes.util.find_library("seccomp")
    if not lib_path:
        return None, None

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
    lib.seccomp_syscall_resolve_name_arch.argtypes = [ctypes.c_uint32, ctypes.c_char_p]
    lib.seccomp_syscall_resolve_name_arch.restype = ctypes.c_int
    lib.seccomp_export_bpf.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.seccomp_export_bpf.restype = ctypes.c_int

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

    def action_code(action_name, errno_ret=1):
        if action_name == "SCMP_ACT_ALLOW":
            return SECCOMP_RET_ALLOW
        if action_name == "SCMP_ACT_LOG":
            return SECCOMP_RET_LOG
        if action_name == "SCMP_ACT_ERRNO":
            return SECCOMP_RET_ERRNO | (errno_ret & 0xFFFF)
        raise AssertionError(f"unexpected action: {action_name}")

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

    default_act = action_code(profile["spec"]["defaultAction"], errno_ret=1)
    ctx = lib.seccomp_init(default_act)
    if not ctx:
        raise AssertionError("seccomp_init failed")

    try:
        for arch in profile["spec"]["architectures"]:
            token = lib.seccomp_arch_resolve_name(arch_names[arch])
            if token == 0:
                raise AssertionError(f"failed to resolve arch {arch}")
            rc = lib.seccomp_arch_add(ctx, token)
            # 0 = added, -17 (-EEXIST) = native arch already present.
            if rc not in (0, -17):
                raise AssertionError(f"seccomp_arch_add({arch}) failed with rc={rc}")

        for rule in profile["spec"]["syscalls"]:
            act = action_code(rule["action"], rule.get("errnoRet", 1))
            if act == default_act:
                continue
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
                # Fail on __NR_SCMP_ERROR (-1): every name must be a known syscall
                # (arch-inapplicable pseudo-syscalls return negative values < -10000).
                if nr == -1:
                    raise AssertionError(f"unknown syscall name in profile: {name!r}")
                rc = lib.seccomp_rule_add_array(
                    ctx, act, nr, len(args), arr if args else None
                )
                if rc != 0:
                    raise AssertionError(
                        f"seccomp_rule_add_array failed for {name} (nr={nr}): rc={rc}"
                    )

        with tempfile.TemporaryFile() as tf:
            rc = lib.seccomp_export_bpf(ctx, tf.fileno())
            if rc != 0:
                raise AssertionError(f"seccomp_export_bpf failed with rc={rc}")
            tf.seek(0)
            bytecode = tf.read()
        return lib, bytecode
    finally:
        lib.seccomp_release(ctx)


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


def seccomp_profiles_by_name(objects):
    profiles = [obj for obj in objects if obj.get("kind") == "SeccompProfile"]
    by_name = {}
    for p in profiles:
        name = p["metadata"]["name"]
        if name in by_name:
            raise AssertionError(f"duplicate SeccompProfile named {name!r}")
        by_name[name] = p
    return by_name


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
        self.assertEqual(seccomp_profiles_by_name(render_security()), {})
        self.assertEqual(
            seccomp_profiles_by_name(render_security("--set", "enableComponent.seccomp=false")),
            {},
        )

    def test_enforcing_multi_arch_defaults_spo_v1_1_2_schema_and_parity_digest(self):
        # Default seccomp=true renders both enforcing `notebook` and legacy `log`
        # during the staged migration release.
        profiles = seccomp_profiles_by_name(render_security("--set", "enableComponent.seccomp=true"))
        self.assertEqual(set(profiles.keys()), {EXPECTED_PROFILE_NAME, LEGACY_PROFILE_NAME})

        for name, doc in profiles.items():
            self.assertEqual(doc["apiVersion"], SPO_SECCOMP_API_VERSION, name)
            self.assertEqual(doc["kind"], "SeccompProfile", name)
            validate_openapi(doc, SPO_V1_1_2_SECCOMP_OPENAPI_SCHEMA)

        notebook = profiles[EXPECTED_PROFILE_NAME]
        spec = notebook["spec"]
        # Enforcing by default (never SCMP_ACT_LOG by default), enabled, and standalone.
        self.assertEqual(spec["defaultAction"], "SCMP_ACT_ERRNO")
        self.assertIn(spec.get("disabled"), (None, False))
        self.assertNotEqual(spec.get("state"), "Disabled")
        self.assertFalse(spec.get("baseProfileName"))
        # Intentionally 64-bit-only (exact equality).
        self.assertEqual(spec["architectures"], ["SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"])

        # Canonical SHA-256 parity digest against scidesktop/deploy/seccomp-apptainer.json.
        digest = hashlib.sha256(
            json.dumps(spec["syscalls"], sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        self.assertEqual(
            digest,
            CANONICAL_SYSCALLS_SHA256,
            "SeccompProfile/notebook syscalls drifted from canonical scidesktop/deploy/seccomp-apptainer.json rules",
        )

        # Setting seccompLegacyLog=false retires the legacy `log` profile cleanly.
        retired = seccomp_profiles_by_name(
            render_security(
                "--set", "enableComponent.seccomp=true",
                "--set", "enableComponent.seccompLegacyLog=false",
            )
        )
        self.assertEqual(set(retired.keys()), {EXPECTED_PROFILE_NAME})

    def test_dangerous_syscalls_not_in_any_permissive_action_and_socketcall_parity_rule(self):
        profile = seccomp_profiles_by_name(
            render_security("--set", "enableComponent.seccomp=true")
        )[EXPECTED_PROFILE_NAME]
        syscalls = profile["spec"]["syscalls"]

        permissive_names = {
            name
            for rule in syscalls
            if rule["action"] in PERMISSIVE_ACTIONS
            for name in rule["names"]
        }
        for dangerous in DANGEROUS_BLOCKED_SYSCALLS:
            self.assertNotIn(
                dangerous,
                permissive_names,
                f"Dangerous syscall {dangerous!r} must not appear in any permissive action",
            )

        # Retained for structural parity with scidesktop/deploy/seccomp-apptainer.json
        # (effective 32-bit i386 calls fail closed via SCMP_ACT_KILL_THREAD arch check).
        socketcall_rules = [r for r in syscalls if "socketcall" in r["names"]]
        self.assertEqual(len(socketcall_rules), 1)
        self.assertEqual(socketcall_rules[0]["action"], "SCMP_ACT_ERRNO")
        self.assertEqual(socketcall_rules[0]["errnoRet"], 38)

    def test_required_apptainer_and_jupyter_syscalls_are_allowed(self):
        profile = seccomp_profiles_by_name(
            render_security("--set", "enableComponent.seccomp=true")
        )[EXPECTED_PROFILE_NAME]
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
        profile = seccomp_profiles_by_name(
            render_security("--set", "enableComponent.seccomp=true")
        )[EXPECTED_PROFILE_NAME]
        syscalls = profile["spec"]["syscalls"]

        unconditional_allowed = {
            name
            for rule in syscalls
            if rule["action"] == "SCMP_ACT_ALLOW" and not rule.get("args")
            for name in rule["names"]
        }
        for filtered in ("socket", "socketpair", "ioctl"):
            self.assertNotIn(filtered, unconditional_allowed)

        flags = 0o2004000  # SOCK_CLOEXEC | SOCK_NONBLOCK
        for domain, sock_type, proto in (
            (1, 1, 0),
            (1, 2 | flags, 0),
            (1, 5, 0),
            (2, 1, 0),
            (2, 1 | flags, 0),
            (2, 2 | flags, 0),
            (10, 1 | flags, 0),
            (10, 2 | flags, 0),
            (16, 3, 0),
            (16, 2, 4),
            (16, 2, 15),
        ):
            self.assertTrue(
                matches_allow_rule(syscalls, "socket", [domain, sock_type, proto]),
                f"Expected socket({domain}, {sock_type}, {proto}) to be allowed",
            )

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

        self.assertTrue(matches_allow_rule(syscalls, "socketpair", [1, 1, 0]))
        for domain in (2, 10, 16, 17):
            self.assertFalse(matches_allow_rule(syscalls, "socketpair", [domain, 1, 0]))

        ioctl_rules = [r for r in syscalls if "ioctl" in r["names"]]
        self.assertEqual(len(ioctl_rules), 32)
        tiocsti = 0x5412
        for blocked_req in (tiocsti, 0x100000000 | tiocsti, 0xFFFFFFFF00000000 | tiocsti):
            self.assertFalse(
                matches_allow_rule(syscalls, "ioctl", [0, blocked_req]),
                f"Expected ioctl({hex(blocked_req)}) to be denied",
            )
        for allowed_req in (0x5401, 0x541B, 0xFFFFFFFF0000541B):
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
        profile = seccomp_profiles_by_name(
            render_security(
                "--set", "enableComponent.seccomp=true",
                "--set", "enableComponent.seccompLogOnly=true",
            )
        )[EXPECTED_PROFILE_NAME]
        validate_openapi(profile, SPO_V1_1_2_SECCOMP_OPENAPI_SCHEMA)
        self.assertEqual(profile["spec"]["defaultAction"], "SCMP_ACT_LOG")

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
            ("--set", "enableComponent.seccomp=true", "--set-string", "enableComponent.seccompLegacyLog=false"),
            ("--set", "enableComponent.seccomp=true", "--set-string", "enableComponent.seccompLegacyLog=true"),
            ("--set", "enableComponent.seccomp=true", "--set", "enableComponent.seccompLegacyLog=1"),
            ("--set", "enableComponent.seccomp=false", "--set-string", "enableComponent.seccompLegacyLog=true"),
        )
        for args in invalid_cases:
            res = run_helm_template("charts/security", *args)
            self.assertNotEqual(
                res.returncode,
                0,
                f"charts/security must reject non-boolean seccomp args: {args}",
            )
            self.assertIn("must be a boolean", res.stderr)

        # Helm drops keys set to null during values coalescing; verify safe defaults.
        self.assertEqual(
            seccomp_profiles_by_name(render_security("--set", "enableComponent.seccomp=null")),
            {},
        )
        null_log_only = seccomp_profiles_by_name(
            render_security(
                "--set", "enableComponent.seccomp=true",
                "--set", "enableComponent.seccompLogOnly=null",
            )
        )[EXPECTED_PROFILE_NAME]
        self.assertEqual(null_log_only["spec"]["defaultAction"], "SCMP_ACT_ERRNO")

    def test_staged_migration_and_apps_validation(self):
        ex = ROOT / "examples/openstack-magnum"
        base_args = [
            "-n", "argo",
            "-f", str(ex / "config.yaml"),
            "-f", str(ex / "org.yaml"),
            "-f", str(ex / "server.yaml"),
            "-f", str(ex / "alerts.yaml"),
        ]

        def render_apps_and_extract(*extra):
            res = run_helm_template("charts/apps", *base_args, *extra)
            self.assertEqual(res.returncode, 0, res.stderr)
            docs = [d for d in yaml.safe_load_all(res.stdout) if d]
            sec_app = next((d for d in docs if d["metadata"]["name"] == "security"), None)
            jh_app = next(d for d in docs if d["metadata"]["name"] == "jupyter")
            jh_vals = yaml.safe_load(
                next(s["helm"]["values"] for s in jh_app["spec"]["sources"] if s.get("path") == "charts/jupyter")
            )
            return docs, sec_app, jh_vals

        # Stage 1 (default): security.seccomp=true keeps Jupyter on operator/log.json
        # while charts/security installs both `notebook` and legacy `log`.
        _, sec_app, jh_vals = render_apps_and_extract("--set", "security.seccomp=true")
        self.assertIsNotNone(sec_app)
        sec_src = next(s for s in sec_app["spec"]["sources"] if s.get("path") == "charts/security")
        sec_vals = yaml.safe_load(sec_src["helm"]["values"])
        self.assertIs(sec_vals["enableComponent"]["seccomp"], True)
        self.assertNotIn("seccompProfile", sec_vals["enableComponent"])
        spo_src = next(s for s in sec_app["spec"]["sources"] if s.get("path") == "deploy/helm")
        self.assertIn("security-profiles-operator", spo_src["repoURL"])
        for item in jh_vals["jupyterhub"]["singleuser"]["profileList"]:
            sc = item["kubespawner_override"]["extra_container_config"]["securityContext"]
            self.assertEqual(
                sc["seccompProfile"],
                {"type": "Localhost", "localhostProfile": "operator/log.json"},
            )

        # Stage 3: switching security.seccompProfile=notebook points Jupyter at operator/notebook.json.
        _, _, jh_nb_vals = render_apps_and_extract(
            "--set", "security.seccomp=true",
            "--set", "security.seccompProfile=notebook",
        )
        for item in jh_nb_vals["jupyterhub"]["singleuser"]["profileList"]:
            sc = item["kubespawner_override"]["extra_container_config"]["securityContext"]
            self.assertEqual(
                sc["seccompProfile"],
                {"type": "Localhost", "localhostProfile": "operator/notebook.json"},
            )

        # Stage 4: retiring legacy log after switchover passes seccompLegacyLog=false to charts/security.
        _, sec_retire, jh_retire_vals = render_apps_and_extract(
            "--set", "security.seccomp=true",
            "--set", "security.seccompProfile=notebook",
            "--set", "security.seccompLegacyLog=false",
        )
        sec_retire_vals = yaml.safe_load(
            next(s["helm"]["values"] for s in sec_retire["spec"]["sources"] if s.get("path") == "charts/security")
        )
        self.assertIs(sec_retire_vals["enableComponent"]["seccompLegacyLog"], False)
        for item in jh_retire_vals["jupyterhub"]["singleuser"]["profileList"]:
            sc = item["kubespawner_override"]["extra_container_config"]["securityContext"]
            self.assertEqual(
                sc["seccompProfile"],
                {"type": "Localhost", "localhostProfile": "operator/notebook.json"},
            )

        # Verify rendered charts/security profile names match both localhostProfile paths.
        rendered_both = seccomp_profiles_by_name(
            render_security("--set", "enableComponent.seccomp=true")
        )
        self.assertIn("notebook", rendered_both)
        self.assertIn("log", rendered_both)

        # Fail-closed guard: seccomp=true + seccompProfile=log + seccompLegacyLog=false must fail.
        for extra in (
            ("--set", "security.seccomp=true", "--set", "security.seccompLegacyLog=false"),
            (
                "--set", "security.seccomp=true",
                "--set", "security.seccompProfile=log",
                "--set", "security.seccompLegacyLog=false",
            ),
        ):
            bad = run_helm_template("charts/apps", *base_args, *extra)
            self.assertNotEqual(bad.returncode, 0, f"expected fail-closed error for {extra}")
            self.assertIn("requires security.seccompLegacyLog=true", bad.stderr)

        # Invalid enum / non-string seccompProfile values must fail.
        for bad_profile in (
            ("--set", "security.seccompProfile=custom"),
            ("--set-string", "security.seccompProfile="),
            ("--set", "security.seccompProfile=123"),
            ("--set", "security.seccompProfile=true"),
            ("--set-string", "security.seccompProfile=../etc/passwd"),
        ):
            bad = run_helm_template("charts/apps", *base_args, *bad_profile)
            self.assertNotEqual(bad.returncode, 0, f"must reject invalid seccompProfile: {bad_profile}")
            self.assertIn("security.seccompProfile must be", bad.stderr)

        # Strict boolean rejection in charts/apps.
        for bad_args in (
            ("--set-string", "security.seccomp=false"),
            ("--set-string", "security.seccomp=true"),
            ("--set", "security.seccomp=1"),
            ("--set", "security.seccomp=true", "--set-string", "security.seccompLogOnly=false"),
            ("--set", "security.seccomp=false", "--set-string", "security.seccompLogOnly=false"),
            ("--set", "security.seccomp=true", "--set-string", "security.seccompLegacyLog=false"),
            ("--set", "security.seccomp=false", "--set-string", "security.seccompLegacyLog=true"),
        ):
            bad = run_helm_template("charts/apps", *base_args, *bad_args)
            self.assertNotEqual(
                bad.returncode,
                0,
                f"charts/apps must reject non-boolean seccomp args: {bad_args}",
            )
            self.assertIn("must be a boolean", bad.stderr)

        # seccompLogOnly=true and/or seccompLegacyLog=true alone must NOT enable security app or seccomp.
        _, sec_none, jh_none = render_apps_and_extract(
            "--set", "security.glycinSandbox=false",
            "--set", "security.cryptnono=false",
            "--set", "security.DNSFilter=false",
            "--set", "security.appArmor=false",
            "--set", "security.cudaUnixSockets=false",
            "--set", "security.matlabUnixSockets=false",
            "--set", "security.seccomp=false",
            "--set", "security.seccompLogOnly=true",
            "--set", "security.seccompLegacyLog=true",
            "--set", "security.logging=false",
            "--set", "security.netpol=false",
            "--set", "security.dropCapabilities=false",
        )
        self.assertIsNone(sec_none)
        for item in jh_none["jupyterhub"]["singleuser"]["profileList"]:
            sc = item["kubespawner_override"]["extra_container_config"]["securityContext"]
            self.assertNotIn("seccompProfile", sc)

    def test_apps_renders_cleanly_when_security_key_is_omitted_across_examples(self):
        cases = (
            ("examples/openstack-magnum", ()),
            ("examples/k3s-generic", ()),
            ("examples/omop-vre", ()),
            ("examples/omop-vre", ("tre.yaml",)),
        )
        for rel_dir, extra_files in cases:
            ex = ROOT / rel_dir
            cfg = yaml.safe_load((ex / "config.yaml").read_text())
            cfg.pop("security", None)
            with tempfile.NamedTemporaryFile("w", suffix=".yaml") as tf:
                yaml.safe_dump(cfg, tf)
                tf.flush()
                args = [
                    "-n", "argo",
                    "-f", tf.name,
                    "-f", str(ex / "org.yaml"),
                    "-f", str(ex / "server.yaml"),
                    "-f", str(ex / "alerts.yaml"),
                ]
                for extra in extra_files:
                    args += ["-f", str(ex / extra)]
                res = run_helm_template("charts/apps", *args)
                self.assertEqual(
                    res.returncode,
                    0,
                    f"charts/apps failed with omitted security key for {rel_dir} {extra_files}:\n{res.stderr}",
                )
                docs = [d for d in yaml.safe_load_all(res.stdout) if d]
                names = {d["metadata"]["name"] for d in docs}
                self.assertIn("jupyter", names)
                self.assertNotIn("security", names)

    def test_apps_rejects_falsy_non_mapping_security_values(self):
        ex = ROOT / "examples/openstack-magnum"
        for bad_val in ([], False, 0, ""):
            cfg = yaml.safe_load((ex / "config.yaml").read_text())
            cfg["security"] = bad_val
            with tempfile.NamedTemporaryFile("w", suffix=".yaml") as tf:
                yaml.safe_dump(cfg, tf)
                tf.flush()
                for extra in (
                    (),
                    ("--show-only", "templates/security.yml"),
                    ("--show-only", "templates/jupyter.yml"),
                ):
                    res = run_helm_template(
                        "charts/apps",
                        "-n", "argo",
                        "-f", tf.name,
                        "-f", str(ex / "org.yaml"),
                        "-f", str(ex / "server.yaml"),
                        "-f", str(ex / "alerts.yaml"),
                        *extra,
                    )
                    self.assertNotEqual(
                        res.returncode,
                        0,
                        f"charts/apps {extra} must reject non-mapping security={bad_val!r}",
                    )
                    self.assertIn("security must be a YAML mapping", res.stderr)

    def test_libseccomp_bpf_enforces_and_audits_across_x86_64_aarch64_and_i386(self):
        enforcing_profile = seccomp_profiles_by_name(
            render_security("--set", "enableComponent.seccomp=true")
        )[EXPECTED_PROFILE_NAME]
        audit_profile = seccomp_profiles_by_name(
            render_security(
                "--set", "enableComponent.seccomp=true",
                "--set", "enableComponent.seccompLogOnly=true",
            )
        )[EXPECTED_PROFILE_NAME]

        lib, enforcing_bpf = compile_profile_to_bpf(enforcing_profile)
        if lib is None:
            self.skipTest("libseccomp shared library not installed on test host")
        _, audit_bpf = compile_profile_to_bpf(audit_profile)

        def nr_for(arch, name):
            nr = lib.seccomp_syscall_resolve_name_arch(arch, name.encode())
            self.assertGreaterEqual(nr, 0, f"failed to resolve {name} for arch {hex(arch)}")
            return nr

        for arch in (AUDIT_ARCH_X86_64, AUDIT_ARCH_AARCH64):
            # 1. Native allowed syscalls return SECCOMP_RET_ALLOW in both modes.
            for allowed in ("read", "write", "clone", "clone3", "unshare", "mount", "umount2", "pivot_root", "epoll_pwait", "memfd_create"):
                nr = nr_for(arch, allowed)
                self.assertEqual(
                    eval_cbpf(enforcing_bpf, arch, nr),
                    SECCOMP_RET_ALLOW,
                    f"arch={hex(arch)} allowed syscall {allowed} denied in enforcing BPF",
                )
                self.assertEqual(
                    eval_cbpf(audit_bpf, arch, nr),
                    SECCOMP_RET_ALLOW,
                    f"arch={hex(arch)} allowed syscall {allowed} not allowed in audit BPF",
                )

            # 2. Native dangerous syscalls return exact SECCOMP_RET_ERRNO|EPERM (enforcing) / SECCOMP_RET_LOG (audit).
            for blocked in (
                "io_uring_setup",
                "bpf",
                "userfaultfd",
                "ptrace",
                "init_module",
                "kexec_load",
                "perf_event_open",
                "keyctl",
                "swapon",
            ):
                nr = nr_for(arch, blocked)
                enf_ret = eval_cbpf(enforcing_bpf, arch, nr)
                self.assertEqual(
                    enf_ret,
                    SECCOMP_RET_ERRNO_EPERM,
                    f"arch={hex(arch)} blocked syscall {blocked} returned {hex(enf_ret)} in enforcing BPF",
                )
                aud_ret = eval_cbpf(audit_bpf, arch, nr)
                self.assertEqual(
                    aud_ret,
                    SECCOMP_RET_LOG,
                    f"arch={hex(arch)} blocked syscall {blocked} returned {hex(aud_ret)} in audit BPF",
                )

            # 3. ioctl: TIOCSTI (0x5412, with or without high 32-bit junk) denied; TCGETS/FIONREAD allowed.
            ioctl_nr = nr_for(arch, "ioctl")
            for tiocsti_req in (0x5412, 0x100005412, 0xFFFFFFFF00005412):
                enf_ret = eval_cbpf(enforcing_bpf, arch, ioctl_nr, (0, tiocsti_req))
                self.assertEqual(
                    enf_ret,
                    SECCOMP_RET_ERRNO_EPERM,
                    f"arch={hex(arch)} TIOCSTI {hex(tiocsti_req)} not denied with EPERM: {hex(enf_ret)}",
                )
                aud_ret = eval_cbpf(audit_bpf, arch, ioctl_nr, (0, tiocsti_req))
                self.assertEqual(aud_ret, SECCOMP_RET_LOG)
            for ok_req in (0x5401, 0x541B, 0xFFFFFFFF0000541B):
                self.assertEqual(
                    eval_cbpf(enforcing_bpf, arch, ioctl_nr, (0, ok_req)),
                    SECCOMP_RET_ALLOW,
                    f"arch={hex(arch)} valid ioctl {hex(ok_req)} denied",
                )

            # 4. socket & socketpair allowed vs denied args.
            socket_nr = nr_for(arch, "socket")
            flags = 0o2004000
            for args in (
                (1, 1, 0),
                (2, 1 | flags, 0),
                (2, 2 | flags, 0),
                (10, 1 | flags, 0),
                (10, 2 | flags, 0),
                (16, 3, 0),
                (16, 2, 4),
                (16, 2, 15),
            ):
                self.assertEqual(
                    eval_cbpf(enforcing_bpf, arch, socket_nr, args),
                    SECCOMP_RET_ALLOW,
                    f"arch={hex(arch)} allowed socket{args} denied",
                )
            for args in (
                (17, 3, 0),
                (2, 3, 1),
                (10, 3, 58),
                (16, 3, 12),
                (38, 5, 0),
            ):
                enf_ret = eval_cbpf(enforcing_bpf, arch, socket_nr, args)
                self.assertEqual(
                    enf_ret,
                    SECCOMP_RET_ERRNO_EPERM,
                    f"arch={hex(arch)} denied socket{args} returned {hex(enf_ret)}",
                )

            socketpair_nr = nr_for(arch, "socketpair")
            self.assertEqual(eval_cbpf(enforcing_bpf, arch, socketpair_nr, (1, 1, 0)), SECCOMP_RET_ALLOW)
            sp_ret = eval_cbpf(enforcing_bpf, arch, socketpair_nr, (2, 1, 0))
            self.assertEqual(sp_ret, SECCOMP_RET_ERRNO_EPERM)

        # 5. 32-bit AUDIT_ARCH_I386 fails closed via SECCOMP_RET_KILL_THREAD (even for read or socketcall).
        for i386_nr in (3, 102):  # i386 read=3, socketcall=102
            self.assertEqual(
                eval_cbpf(enforcing_bpf, AUDIT_ARCH_I386, i386_nr),
                SECCOMP_RET_KILL_THREAD,
                f"32-bit AUDIT_ARCH_I386 syscall {i386_nr} must fail closed with SECCOMP_RET_KILL_THREAD",
            )
            self.assertEqual(
                eval_cbpf(audit_bpf, AUDIT_ARCH_I386, i386_nr),
                SECCOMP_RET_KILL_THREAD,
                f"32-bit AUDIT_ARCH_I386 syscall {i386_nr} must fail closed with SECCOMP_RET_KILL_THREAD even in audit mode",
            )


if __name__ == "__main__":
    unittest.main()
