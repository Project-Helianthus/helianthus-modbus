#!/usr/bin/env python3
"""Validate the public runtime boundary without importing product code."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Iterable


EXPECTED_POLICY = {
    "schema": "helianthus-modbus-boundary/v2",
    "mode": "vendor_neutral_transport",
    "implementation_lock": "m2_configured_serial_transport",
    "trusted_go_tool_sha256": {
        "scripts/acceptance_evidence/doc.go": (
            "782265598efd135fec2ca6b2bbd3c3dccae77383e51992f15b9d134b4cf989d3"
        ),
        "scripts/acceptance_evidence/main.go": (
            "903cfc5df5569c316186032ab2da644dcb664a51548b064e3d3e67c945b96880"
        ),
        "scripts/read_only_surface/doc.go": (
            "347a388e7438cd5234423bab6d561960b87e50f870cd1651a06905b506a9a877"
        ),
        "scripts/read_only_surface/main.go": (
            "ac4488f126b9cf096e867cb48a718553764f180072b221a592624677f4fb92b2"
        ),
    },
    "trusted_python_tool_sha256": {
        "scripts/validate_m1_02_acceptance.py": (
            "f64e579546bb49c22cdc092cae63d297d846e7e0d31aa46a91bddacc20b69092"
        ),
        "scripts/validate_m1_03_acceptance.py": (
            "f2398fc7b1f83180ac451642288f47900896b47f3be7da691e8405feb4394bb6"
        ),
        "scripts/validate_m1_04_acceptance.py": (
            "67eefbf1db0b90cf172e627ad9c21a1a6641d8231500504d7f3b3e9f55d93add"
        ),
        "scripts/validate_m1_06_conformance.py": (
            "8b22bfcfccecc23e6aa0c9c4661a0ca6d98f45f7813afca9e78c1af9a4b544d6"
        ),
    },
    "allowed_operations": [
        {"function_code": 3, "name": "read_holding_registers"},
        {"function_code": 4, "name": "read_input_registers"},
        {
            "function_code_policy": "caller_supplied_non_exception_byte",
            "name": "generic_private_function_code",
        },
        {
            "function_code": 43,
            "mei_type": 14,
            "name": "read_device_identification",
        },
        {"function_code": 5, "name": "write_single_coil"},
        {"function_code": 6, "name": "write_single_register"},
        {"function_code": 15, "name": "write_multiple_coils"},
        {"function_code": 16, "name": "write_multiple_registers"},
        {
            "name": "opt_in_activation_echo",
            "description": "opaque bytes equal to a caller-configured greeting, written only after admission",
        },
    ],
    "allowed_project_import_prefixes": [
        "github.com/Project-Helianthus/helianthus-modbus"
    ],
    "forbidden_source_tokens": [
        "fronius",
        "growatt",
        "huawei",
        "sunspec",
        "maskwriteregister",
        "readwritemultipleregisters",
        "arbitraryfunction",
        "customfunction",
        "functioncodeoverride",
    ],
    "write_support": "configured_stream_only",
}


class PolicyError(RuntimeError):
    pass


TRUSTED_GO_TOOL_FILES = {
    "scripts/acceptance_evidence/doc.go",
    "scripts/acceptance_evidence/main.go",
    "scripts/read_only_surface/doc.go",
    "scripts/read_only_surface/main.go",
}
TRUSTED_PYTHON_TOOL_FILES = {
    "scripts/validate_m1_02_acceptance.py",
    "scripts/validate_m1_03_acceptance.py",
    "scripts/validate_m1_04_acceptance.py",
    "scripts/validate_m1_06_conformance.py",
}


def is_trusted_go_tool(path: Path, root: Path) -> bool:
    relative = path.relative_to(root).as_posix()
    return relative in TRUSTED_GO_TOOL_FILES


def load_policy(root: Path) -> dict[str, object]:
    path = root / "policy" / "phase1-readonly.json"
    try:
        policy = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PolicyError(f"cannot load {path}: {exc}") from exc
    if (
        policy.get("schema") != "helianthus-modbus-boundary/v2"
        or policy.get("mode") != "vendor_neutral_transport"
        or policy.get("implementation_lock") != "m2_configured_serial_transport"
        or policy.get("write_support") != "configured_stream_only"
    ):
        raise PolicyError("transport policy identity differs from the configured-stream contract")
    if policy.get("allowed_operations") != EXPECTED_POLICY.get("allowed_operations") or (
        policy.get("forbidden_source_tokens") != EXPECTED_POLICY.get("forbidden_source_tokens")
    ):
        raise PolicyError("transport policy operation or semantic boundary changed")
    return policy


def validate_imports(imports: Iterable[str], policy: dict[str, object]) -> None:
    allowed = tuple(str(item) for item in policy["allowed_project_import_prefixes"])
    project_prefix = "github.com/Project-Helianthus/"
    for import_path in imports:
        permitted = any(
            import_path == prefix or import_path.startswith(prefix + "/")
            for prefix in allowed
        )
        if import_path.startswith(project_prefix) and not permitted:
            raise PolicyError(f"forbidden Helianthus dependency: {import_path}")


def validate_go_sources(root: Path, policy: dict[str, object]) -> None:
    forbidden = tuple(str(item) for item in policy["forbidden_source_tokens"])
    for path in sorted(root.rglob("*.go")):
        if ".git" in path.parts:
            continue
        compact = re.sub(r"[^a-z0-9]+", "", path.read_text(encoding="utf-8").lower())
        for token in forbidden:
            if token in compact:
                raise PolicyError(f"{path.relative_to(root)} contains forbidden token {token}")


def product_go_sources(root: Path) -> dict[str, str]:
    return {
        path.relative_to(root).as_posix(): path.read_text(encoding="utf-8")
        for path in sorted(root.rglob("*.go"))
        if ".git" not in path.parts
        and not path.name.endswith("_test.go")
        and not is_trusted_go_tool(path, root)
    }


_TCP_ENCODE = "return encodeTCPADU(transactionID, unitID, pdu)"
_RTU_ENCODE = "return encodeRTUADU(unitID, pdu)"
_EXPECTED_WRITE_SITES = [
    ("rtu_serial.go", "return backend.Write(ctx, frame)"),
    ("rtu_serial_linux.go", "written, err := backend.file.Write(frame)"),
    ("tcp_transport.go", "written, writeErr := transport.conn.Write(adu)"),
]
_EXPECTED_TCP_ENCODERS = [
    ("private_function.go", _TCP_ENCODE),
    ("register_write.go", _TCP_ENCODE),
    ("register_write.go", _TCP_ENCODE),
    ("register_write.go", _TCP_ENCODE),
    ("register_write.go", _TCP_ENCODE),
    ("register_write.go", _TCP_ENCODE),
    ("tcp_adu.go", _TCP_ENCODE),
    ("tcp_adu.go", _TCP_ENCODE),
    ("tcp_adu.go", "func encodeTCPADU("),
]
_EXPECTED_RTU_ENCODERS = [
    ("private_function.go", _RTU_ENCODE),
    ("register_write.go", _RTU_ENCODE),
    ("register_write.go", _RTU_ENCODE),
    ("register_write.go", _RTU_ENCODE),
    ("register_write.go", _RTU_ENCODE),
    ("register_write_rtu.go", "frame, err := encodeRTUADU(unit, pdu)"),
    ("rtu_adu.go", _RTU_ENCODE),
    ("rtu_adu.go", _RTU_ENCODE),
    ("rtu_adu.go", "func encodeRTUADU(unitID byte, pdu []byte) ([]byte, error) {"),
]
_EXPECTED_FUNCTION_CODES = {
    "FunctionReadHoldingRegisters": 3,
    "FunctionReadInputRegisters": 4,
    "FunctionEncapsulatedInterface": 43,
    "FunctionWriteSingleCoil": 5,
    "FunctionWriteSingleRegister": 6,
    "FunctionWriteMultipleCoils": 15,
    "FunctionWriteMultipleRegisters": 16,
}
_EXPECTED_BYTE_APIS = {
    "device_id.go": ["EncodePDU"],
    "pdu.go": ["EncodePDU"],
    "private_function.go": [
        "Begin", "Bytes", "Bytes", "EncodePDU", "EncodeRTUPrivateFunctionADU",
        "EncodeTCPPrivateFunctionADU", "Payload", "Payload", "Payload",
    ],
    "register_write.go": [
        "EncodeRTUWriteMultipleCoilsADU", "EncodeRTUWriteMultipleRegistersADU",
        "EncodeRTUWriteSingleCoilADU", "EncodeRTUWriteSingleRegisterADU",
        "EncodeTCPWriteMultipleCoilsADU", "EncodeTCPWriteMultipleRegistersADU",
        "EncodeTCPWriteSingleCoilADU", "EncodeTCPWriteSingleRegisterADU",
    ],
    "rtu_adu.go": [
        "Bytes", "Bytes", "Bytes", "EncodeRTUDeviceIDAccessADU", "EncodeRTUReadADU", "PDU",
    ],
    "runtime_acquisition.go": [
        "GobEncode", "GobEncode", "GobEncode", "MarshalBinary", "MarshalBinary",
        "MarshalBinary", "MarshalJSON", "MarshalJSON", "MarshalJSON", "MarshalJSON",
        "MarshalJSON", "MarshalText", "MarshalText",
    ],
    "runtime_normalization.go": ["AppendJSON", "Bytes", "MarshalJSON"],
    "tcp_adu.go": ["Bytes", "EncodeTCPDeviceIDAccessADU", "EncodeTCPReadADU", "PDU"],
    "tcp_owner.go": ["Bytes"],
}
_EXPECTED_PDU_LITERALS = {"device_id.go": 1, "pdu.go": 1, "register_write.go": 2}


def validate_read_only_wire_surface(root: Path) -> None:
    sources = product_go_sources(root)
    output_call = re.compile(
        r"\.(?:Write|WriteString|WriteByte|WriteRune|WriteTo|ReadFrom|Encode|Flush)"
        r"\s*\(|\b(?:io\.(?:Copy|CopyBuffer|CopyN)|fmt\.Fprint(?:f|ln)?|"
        r"os\.WriteFile)\s*\("
    )
    write_sites = [
        (relative, line.strip())
        for relative, source in sources.items()
        for line in source.splitlines()
        if output_call.search(line)
    ]
    if write_sites != _EXPECTED_WRITE_SITES:
        raise PolicyError(f"unexpected product write sites: {write_sites}")

    raw_encoder_sites = [
        (relative, line.strip())
        for relative, source in sources.items()
        for line in source.splitlines()
        if re.search(r"\bencodeTCPADU\s*\(", line)
    ]
    if raw_encoder_sites != _EXPECTED_TCP_ENCODERS:
        raise PolicyError(f"unexpected raw TCP encoder sites: {raw_encoder_sites}")

    raw_rtu_encoder_sites = [
        (relative, line.strip())
        for relative, source in sources.items()
        for line in source.splitlines()
        if re.search(r"\bencodeRTUADU\s*\(", line)
    ]
    if raw_rtu_encoder_sites != _EXPECTED_RTU_ENCODERS:
        raise PolicyError(f"unexpected raw RTU encoder sites: {raw_rtu_encoder_sites}")

    function_codes: dict[str, int] = {}
    declaration = re.compile(
        r"^\s*(\w+)\s+FunctionCode\s*=\s*(0x[0-9a-fA-F]+|\d+)\s*$"
    )
    for source in sources.values():
        for line in source.splitlines():
            match = declaration.match(line)
            if match:
                function_codes[match.group(1)] = int(match.group(2), 0)
    if function_codes != _EXPECTED_FUNCTION_CODES:
        raise PolicyError(f"unexpected function-code declarations: {function_codes}")

    byte_api_pattern = re.compile(
        r"func\s+(?:\([^)]*\)\s+)?([A-Z]\w*)\s*"
        r"\([^)]*\)\s*(?:\(\s*)?\[\]byte",
        re.MULTILINE,
    )
    byte_apis = {
        relative: sorted(byte_api_pattern.findall(source))
        for relative, source in sources.items()
        if byte_api_pattern.search(source)
    }
    if byte_apis != _EXPECTED_BYTE_APIS:
        raise PolicyError(f"unexpected exported byte APIs: {byte_apis}")

    pdu_literals = {
        relative: source.count("return []byte{")
        for relative, source in sources.items()
        if "return []byte{" in source
    }
    if pdu_literals != _EXPECTED_PDU_LITERALS:
        raise PolicyError(f"unexpected direct PDU emitters: {pdu_literals}")
    if "return []byte{\n\t\tbyte(request.function)," not in sources["pdu.go"]:
        raise PolicyError("register PDU does not emit its validated function")
    if (
        "return []byte{\n\t\tbyte(FunctionEncapsulatedInterface),"
        not in sources["device_id.go"]
    ):
        raise PolicyError("Device Identification PDU function changed")


def validate_tool_lock(root: Path, policy: dict[str, object]) -> None:
    expected = {
        str(path): str(digest)
        for path, digest in policy["trusted_go_tool_sha256"].items()
    }
    if set(expected) != TRUSTED_GO_TOOL_FILES:
        raise PolicyError("trusted Go-tool inventory changed")
    for relative, digest in expected.items():
        actual = hashlib.sha256((root / relative).read_bytes()).hexdigest()
        if actual != digest:
            raise PolicyError(f"trusted Go-tool content changed: {relative}")


def validate_python_tool_lock(root: Path, policy: dict[str, object]) -> None:
    expected = {
        str(path): str(digest)
        for path, digest in policy["trusted_python_tool_sha256"].items()
    }
    if set(expected) != TRUSTED_PYTHON_TOOL_FILES:
        raise PolicyError("trusted Python-tool inventory changed")
    for relative, digest in expected.items():
        actual = hashlib.sha256((root / relative).read_bytes()).hexdigest()
        if actual != digest:
            raise PolicyError(f"trusted Python-tool content changed: {relative}")


def go_imports(root: Path) -> list[str]:
    result = subprocess.run(
        [
            "go",
            "list",
            "-f",
            (
                '{{range .Imports}}{{.}}{{"\\n"}}{{end}}'
                '{{range .TestImports}}{{.}}{{"\\n"}}{{end}}'
                '{{range .XTestImports}}{{.}}{{"\\n"}}{{end}}'
            ),
            "./...",
        ],
        cwd=root,
        env={**__import__("os").environ, "GOWORK": "off"},
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise PolicyError(f"go list failed: {result.stderr.strip()}")
    return [line for line in result.stdout.splitlines() if line]


def validate_go_packages(root: Path) -> None:
    expected = {
        "github.com/Project-Helianthus/helianthus-modbus",
        (
            "github.com/Project-Helianthus/helianthus-modbus/"
            "scripts/acceptance_evidence"
        ),
        (
            "github.com/Project-Helianthus/helianthus-modbus/"
            "scripts/read_only_surface"
        ),
        "github.com/Project-Helianthus/helianthus-modbus/session",
    }
    result = subprocess.run(
        ["go", "list", "-f", "{{.ImportPath}}", "./..."],
        cwd=root,
        env={**__import__("os").environ, "GOWORK": "off"},
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise PolicyError(f"go list failed: {result.stderr.strip()}")
    actual = {line for line in result.stdout.splitlines() if line}
    if actual != expected:
        raise PolicyError(f"Go package inventory changed: {sorted(actual)}")


def validate(root: Path) -> None:
    policy = load_policy(root)
    validate_tool_lock(root, policy)
    validate_python_tool_lock(root, policy)
    validate_go_packages(root)
    validate_read_only_wire_surface(root)
    validate_imports(go_imports(root), policy)
    validate_go_sources(root, policy)


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    try:
        validate(root)
    except PolicyError as exc:
        print(f"scope policy failed: {exc}", file=sys.stderr)
        return 1
    print("Scope policy passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
