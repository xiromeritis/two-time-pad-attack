# JSON dataset loader and strict schema, type, and value validator.

from dataclasses import dataclass
import json

# Fixed JSON schema keys
KEY_MESSAGE_TYPES = "message_types"
KEY_IVS = "ivs"
KEY_INDEX = "index"
KEY_CIPHERTEXTS = "ciphertexts"


class ParseError(Exception):
    def __init__(self, err_type: str, subject: str, reason: str) -> None:
        self.err_type = err_type
        self.subject = subject
        self.reason = reason
        super().__init__(f"[{err_type}] {subject}: {reason}")


@dataclass(frozen=True)
class MsgType:
    label: str
    positions: list[bytes]  # Allowed ASCII byte values at each byte index


@dataclass(frozen=True)
class IVGroup:
    index: int
    ciphers: list[bytes]


@dataclass(frozen=True)
class IVDataset:
    types: list[MsgType]
    groups: list[IVGroup]


def _parse_iv_index(raw_index: str, ctx: str) -> int:
    # Require a positive base-10 integer string (>= 1)
    if raw_index == "":
        raise ParseError("Value error", f"{ctx} key", "empty string")
    if not raw_index[0].isdigit():
        raise ParseError(
            "Value error",
            f"{ctx} key",
            f"invalid non-digit char '{raw_index[0]}' in \"{raw_index}\"",
        )
    if not raw_index.isdigit():
        raise ParseError(
            "Value error",
            f"{ctx} key",
            f"non-numeric characters in \"{raw_index}\"",
        )
    val = int(raw_index, 10)
    if val < 1:
        raise ParseError("Value error", f"{ctx} key", f"invalid index {val} < 1")
    return val


def _parse_bin_bytes(raw_cipher: str, ctx: str) -> bytes:
    # Convert space-separated 8-bit binary tokens into raw bytes
    if raw_cipher == "":
        raise ParseError("Value error", f"{ctx} key", "empty string")

    tokens = raw_cipher.split(" ")
    out = bytearray()
    for tok in tokens:
        if len(tok) != 8:
            raise ParseError(
                "Value error",
                f"{ctx} key",
                f"invalid token \"{tok}\" length {len(tok)} != 8 bits",
            )
        if any(ch not in ("0", "1") for ch in tok):
            raise ParseError(
                "Value error",
                f"{ctx} key",
                f"token \"{tok}\" contains non-binary character",
            )
        out.append(int(tok, 2))
    return bytes(out)


def _parse_message_types(root: dict) -> list[MsgType]:
    # Dynamically read all message format types and their allowed byte sets
    if KEY_MESSAGE_TYPES not in root:
        raise ParseError("Schema error", f"{KEY_MESSAGE_TYPES} key", "missing")

    types_obj = root[KEY_MESSAGE_TYPES]
    if not isinstance(types_obj, dict):
        raise ParseError("Type error", f"{KEY_MESSAGE_TYPES} key", "value not an object")
    if len(types_obj) == 0:
        raise ParseError("Value error", f"{KEY_MESSAGE_TYPES} object", "empty")

    parsed_types: list[MsgType] = []
    for key, pos_arr in types_obj.items():
        if not isinstance(key, str) or len(key.strip()) == 0:
            raise ParseError("Value error", f"{KEY_MESSAGE_TYPES}.{key} key", "empty label")
        if not isinstance(pos_arr, list):
            raise ParseError("Type error", f"{KEY_MESSAGE_TYPES}.{key} key", "value not an array")
        if len(pos_arr) == 0:
            raise ParseError("Value error", f"{KEY_MESSAGE_TYPES}.{key} array", "empty")

        positions: list[bytes] = []
        for p, choice_arr in enumerate(pos_arr):
            if not isinstance(choice_arr, list):
                raise ParseError("Type error", f"{KEY_MESSAGE_TYPES}.{key}[{p}] element", "not an array")
            if len(choice_arr) == 0:
                raise ParseError("Value error", f"{KEY_MESSAGE_TYPES}.{key}[{p}] array", "empty")

            allowed = bytearray()
            for c, ch_item in enumerate(choice_arr):
                if not isinstance(ch_item, str):
                    raise ParseError(
                        "Type error",
                        f"{KEY_MESSAGE_TYPES}.{key}[{p}][{c}] element",
                        "not a str",
                    )
                if len(ch_item) != 1:
                    raise ParseError(
                        "Value error",
                        f"{KEY_MESSAGE_TYPES}.{key}[{p}][{c}] element",
                        "strlen()!=1",
                    )
                allowed.append(ord(ch_item))
            positions.append(bytes(allowed))

        parsed_types.append(MsgType(label=key, positions=positions))

    print(f"\t* {KEY_MESSAGE_TYPES}: parsed\n\t\t[count: {len(parsed_types)} message format type(s)]")
    return parsed_types


def _parse_ivs(root: dict) -> list[IVGroup]:
    # Dynamically read all IV groups and their binary ciphertext sequences
    if KEY_IVS not in root:
        raise ParseError("Schema error", f"{KEY_IVS} key", "missing")

    ivs_arr = root[KEY_IVS]
    if not isinstance(ivs_arr, list):
        raise ParseError("Type error", f"{KEY_IVS} key", "value not an array")
    if len(ivs_arr) == 0:
        raise ParseError("Value error", f"{KEY_IVS} array", "empty")

    groups: list[IVGroup] = []
    total_ciphers = 0

    for idx, iv_obj in enumerate(ivs_arr):
        if not isinstance(iv_obj, dict):
            raise ParseError("Type error", f"{KEY_IVS}[{idx}] element", "not an object")

        if KEY_INDEX not in iv_obj:
            raise ParseError("Schema error", f"{KEY_IVS}[{idx}].{KEY_INDEX} key", "missing")
        index_item = iv_obj[KEY_INDEX]
        if not isinstance(index_item, str):
            raise ParseError("Type error", f"{KEY_IVS}[{idx}].{KEY_INDEX} key", "value not a str")

        iv_index = _parse_iv_index(index_item, f"{KEY_IVS}[{idx}].{KEY_INDEX}")

        if KEY_CIPHERTEXTS not in iv_obj:
            raise ParseError("Schema error", f"IV_{iv_index}.{KEY_CIPHERTEXTS} key", "missing")
        cipher_arr = iv_obj[KEY_CIPHERTEXTS]
        if not isinstance(cipher_arr, list):
            raise ParseError("Type error", f"IV_{iv_index}.{KEY_CIPHERTEXTS} key", "value not an array")
        if len(cipher_arr) == 0:
            raise ParseError("Value error", f"IV_{iv_index}.{KEY_CIPHERTEXTS} array", "empty")

        ciphers: list[bytes] = []
        for j, c_item in enumerate(cipher_arr):
            if not isinstance(c_item, str):
                raise ParseError(
                    "Type error",
                    f"IV_{iv_index}.{KEY_CIPHERTEXTS}[{j}] element",
                    "not a str",
                )
            ciphers.append(_parse_bin_bytes(c_item, f"IV_{iv_index}.{KEY_CIPHERTEXTS}[{j}]"))

        total_ciphers += len(ciphers)
        groups.append(IVGroup(index=iv_index, ciphers=ciphers))

    print(f"\t* {KEY_IVS}: parsed\n\t\t[count: {len(groups)} group(s), {total_ciphers} ciphertext(s)]")
    return groups


def parse_data(path: str) -> IVDataset:
    # Read JSON file, verify syntax, and build the validated dataset
    try:
        with open(path, "r", encoding="utf-8") as fp:
            raw_text = fp.read()
    except OSError as exc:
        reason = exc.strerror.lower() if exc.strerror else "not opened"
        raise ParseError("I/O error", f"{path} file", reason) from exc

    print(f"{path} file: loaded ({len(raw_text.encode('utf-8'))}B)")

    try:
        root = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        lines = raw_text.splitlines()
        bad_line = lines[exc.lineno - 1].strip() if 0 < exc.lineno <= len(lines) else ""
        raise ParseError(
            "Syntax error",
            f"{path} file",
            f"line {exc.lineno}, col {exc.colno}: {bad_line}",
        ) from exc

    if not isinstance(root, dict):
        raise ParseError("Type error", f"{path} file", "root value not an object")

    msg_types = _parse_message_types(root)
    iv_groups = _parse_ivs(root)

    print(f"{path} file: ready")
    return IVDataset(types=msg_types, groups=iv_groups)