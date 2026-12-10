# Three-step Two-Time Pad cryptanalysis solver and UTF-8 table renderer.

from collections.abc import Sequence
from dataclasses import dataclass
import shutil
import itertools
import re
import sys

from parser import IVGroup, IVDataset, MsgType

BIN_BLOCK_WIDTH = 11  # Exact visible width of "(01110101)₂"

_SUB_TABLE = str.maketrans("0123456789", "₀₁₂₃₄₅₆₇₈₉")
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

# ANSI style codes shared with main.py
STYLE_RESET = "0"
STYLE_DIM = "2"
STYLE_GREEN = "1;32"
STYLE_YELLOW = "1;33"
STYLE_MAGENTA = "1;35"
STYLE_CYAN = "1;36"


def style(text: str, code: str) -> str:
    # Apply ANSI color only when writing to an interactive terminal
    if not getattr(sys.stdout, "isatty", lambda: False)():
        return text
    return f"\033[{code}m{text}\033[{STYLE_RESET}m"


def visible_len(text: str) -> int:
    # Measure display width excluding invisible ANSI escape codes
    return len(_ANSI_RE.sub("", text))


def pad_left(text: str, width: int) -> str:
    return text + " " * max(0, width - visible_len(text))


def pad_center(text: str, width: int) -> str:
    extra = max(0, width - visible_len(text))
    left = extra // 2
    right = extra - left
    return (" " * left) + text + (" " * right)


def sub(value: int | str) -> str:
    return str(value).translate(_SUB_TABLE)


class SolverError(Exception):
    def __init__(self, err_type: str, subject: str, reason: str) -> None:
        self.err_type = err_type
        self.subject = subject
        self.reason = reason
        super().__init__(f"[{err_type}] {subject}: {reason}")


@dataclass(frozen=True)
class IVSolution:
    prs: bytes
    plaintexts: list[bytes]
    type_labels: list[str]


def bytes_to_ascii(data: bytes) -> str:
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data)


def print_aligned_bytes(
    indent: str,
    label: str,
    data: bytes,
    show_ascii: bool = True,
    value_style: str | None = None,
) -> None:
    # Fit as many bytes per row as the current terminal width allows without wrapping
    prefix = f"{label}: "
    pad_width = len(indent) + visible_len(prefix)
    pad = " " * visible_len(prefix)

    term_cols = shutil.get_terminal_size(fallback=(120, 24)).columns
    usable_cols = max(BIN_BLOCK_WIDTH, term_cols - pad_width)
    bytes_per_row = max(1, (usable_cols + 1) // (BIN_BLOCK_WIDTH + 1))

    def paint(tok: str) -> str:
        return style(tok, value_style) if value_style else tok

    for offset in range(0, len(data), bytes_per_row):
        chunk = data[offset : offset + bytes_per_row]
        row_prefix = prefix if offset == 0 else pad

        bin_row = " ".join(paint(pad_center(f"({b:08b})₂", BIN_BLOCK_WIDTH)) for b in chunk)
        dec_row = " ".join(paint(pad_center(f"({b})₁₀", BIN_BLOCK_WIDTH)) for b in chunk)

        print(f"{indent}{row_prefix}{bin_row}")
        print(f"{indent}{pad}{dec_row}")

        if show_ascii:
            asc_row = " ".join(
                paint(pad_center(repr(chr(b) if 32 <= b < 127 else "."), BIN_BLOCK_WIDTH))
                for b in chunk
            )
            print(f"{indent}{pad}{asc_row}")
        print()


def print_box_table(
    indent: str,
    headers: Sequence[str],
    rows: Sequence[Sequence[str] | None],
) -> None:
    # Render a Unicode box-drawn table; None rows insert horizontal dividers
    widths = [visible_len(h) for h in headers]
    for row in rows:
        if row is None:
            continue
        for col_idx, cell in enumerate(row):
            widths[col_idx] = max(widths[col_idx], visible_len(cell))

    def fmt_row(cells: Sequence[str]) -> str:
        padded = [
            f" {pad_left(cells[0], widths[0])} ",
            *(f" {pad_center(cells[col], widths[col])} " for col in range(1, len(cells))),
        ]
        return f"{indent}│" + "│".join(padded) + "│"

    top = f"{indent}┌" + "┬".join("─" * (w + 2) for w in widths) + "┐"
    mid = f"{indent}├" + "┼".join("─" * (w + 2) for w in widths) + "┤"
    bot = f"{indent}└" + "┴".join("─" * (w + 2) for w in widths) + "┘"

    print(top)
    print(fmt_row(headers))
    print(mid)
    for idx, row in enumerate(rows):
        if row is None:
            if 0 < idx < len(rows) - 1:
                print(mid)
        else:
            print(fmt_row(row))
    print(bot)
    print()


def _print_xor_table(
    indent: str,
    title: str,
    row_a: tuple[str, bytes],
    row_b: tuple[str, bytes],
    row_res: tuple[str, bytes],
    result_style: str = STYLE_CYAN,
    highlight_zero_leakage: bool = False,
) -> None:
    num_bytes = len(row_res[1])
    headers = [title] + [f"[byte = {p + 1}]" for p in range(num_bytes)] + ["Gate"]

    res_cells: list[str] = []
    for b in row_res[1]:
        tok = f"({b:08b})₂"
        if highlight_zero_leakage and b == 0:
            res_cells.append(style(tok, STYLE_YELLOW))
        else:
            res_cells.append(style(tok, result_style))

    rows: list[list[str] | None] = [
        [style(row_a[0], STYLE_DIM)] + [style(f"({b:08b})₂", STYLE_DIM) for b in row_a[1]] + [style("⊕", STYLE_YELLOW)],
        [style(row_b[0], STYLE_DIM)] + [style(f"({b:08b})₂", STYLE_DIM) for b in row_b[1]] + [""],
        None,
        [style(row_res[0], result_style)] + res_cells + [""],
    ]
    print_box_table(indent, headers, rows)


def _print_iv_summary_tables(
    indent: str,
    iv_num: int,
    prs: bytes,
    ciphers: list[bytes],
    plains: list[bytes],
) -> None:
    num_bytes = len(prs)
    byte_headers = [f"[byte = {p + 1}]" for p in range(num_bytes)]

    entries: list[tuple[str, bytes, str]] = [
        (f"PRS^(IV{sub(iv_num)})", prs, STYLE_GREEN),
    ]
    for j, cj in enumerate(ciphers):
        entries.append((f"c{sub(j + 1)}^(IV{sub(iv_num)})", cj, STYLE_DIM))
    for j, mj in enumerate(plains):
        entries.append((f"m{sub(j + 1)}^(IV{sub(iv_num)})", mj, STYLE_MAGENTA))

    bin_rows = [
        [style(lbl, st)] + [style(f"({data[p]:08b})₂", st) for p in range(num_bytes)]
        for lbl, data, st in entries
    ]
    dec_rows = [
        [style(lbl, st)] + [style(f"({data[p]})₁₀", st) for p in range(num_bytes)]
        for lbl, data, st in entries
    ]
    asc_rows = [
        [style(lbl, st)]
        + [
            style(f"'{chr(data[p])}'" if 32 <= data[p] < 127 else f"ctrl({data[p]})", st)
            for p in range(num_bytes)
        ]
        for lbl, data, st in entries
    ]

    print_box_table(indent, ["Binary (0b)", *byte_headers], bin_rows)
    print_box_table(indent, ["Decimal (10)", *byte_headers], dec_rows)
    print_box_table(indent, ["ASCII", *byte_headers], asc_rows)


def _solve_iv_group(ds: IVDataset, grp: IVGroup) -> list[IVSolution]:
    max_len = max(len(c) for c in grp.ciphers)
    iv_tag = f"IV{sub(grp.index)}"

    print("═" * 76)
    print(f"Initialization Vector {grp.index} ({style(iv_tag, STYLE_CYAN)}) — {len(grp.ciphers)} ciphertexts, {max_len} bytes")
    print("═" * 76)

    if len(grp.ciphers) < 2:
        raise SolverError(
            "Value error",
            f"IV_{grp.index} group",
            "requires ≥ 2 ciphertexts for PRS reuse",
        )

    # Use c_2 as pivot when >= 3 ciphertexts exist to match the algebraic derivation
    pivot_idx = 1 if len(grp.ciphers) >= 3 else 0
    if len(grp.ciphers[pivot_idx]) < max_len:
        pivot_idx = next(i for i, c in enumerate(grp.ciphers) if len(c) == max_len)

    cpiv = grp.ciphers[pivot_idx]
    piv_num = sub(pivot_idx + 1)

    # Step 1: Eliminate the shared PRS keystream via pairwise ciphertext XORs
    print(f"  [Step 1] Keystream elimination (cⱼ^({iv_tag}) ⊕ c{piv_num}^({iv_tag})):\n")
    diffs: dict[int, bytes] = {}
    prime_count = 0

    for j, cj in enumerate(grp.ciphers):
        if j == pivot_idx:
            continue
        common_len = min(len(cj), len(cpiv))
        diffs[j] = bytes(cj[p] ^ cpiv[p] for p in range(common_len))

        if prime_count == 0:
            sym = f"c^({iv_tag})"
        elif prime_count == 1:
            sym = f"c′^({iv_tag})"
        else:
            sym = f"c^({prime_count + 1})({iv_tag})"
        prime_count += 1

        j_num = sub(j + 1)
        print(
            f"    {style(sym, STYLE_CYAN)} = c{j_num}^({iv_tag}) ⊕ c{piv_num}^({iv_tag}) "
            f"= m{j_num}^({iv_tag}) ⊕ m{piv_num}^({iv_tag})"
        )
        _print_xor_table(
            "    ",
            f"{sym} = c{j_num} ⊕ c{piv_num}",
            (f"c{j_num}^({iv_tag})", cj[:common_len]),
            (f"c{piv_num}^({iv_tag})", cpiv[:common_len]),
            (sym, diffs[j]),
            result_style=STYLE_CYAN,
            highlight_zero_leakage=True,
        )

    # Step 2: Test type assignments and deduce valid bytes for the pivot plaintext
    solutions: list[IVSolution] = []
    type_case_num = 0

    for assignment in itertools.product(ds.types, repeat=len(grp.ciphers)):
        if any(len(mt.positions) != len(ct) for mt, ct in zip(assignment, grp.ciphers)):
            continue

        mt_piv: MsgType = assignment[pivot_idx]
        valid_piv_bytes: list[list[int]] = []
        possible = True

        for p in range(len(cpiv)):
            candidates = set(mt_piv.positions[p])
            for j, diff in diffs.items():
                if p < len(diff):
                    other_allowed = assignment[j].positions[p]
                    candidates &= {b ^ diff[p] for b in other_allowed}
            if not candidates:
                possible = False
                break
            valid_piv_bytes.append(sorted(candidates))

        if not possible:
            continue

        type_case_num += 1
        if type_case_num == 1:
            print(f"  [Step 2] Type identification & byte-by-byte deduction of {style(f'm{piv_num}^({iv_tag})', STYLE_CYAN)}:\n")

        assign_desc = ", ".join(
            f"m{sub(j + 1)} = {style(f'type {mt.label!r}', STYLE_MAGENTA)}"
            for j, mt in enumerate(assignment)
        )
        print(f"    • Type assignment #{type_case_num}: {assign_desc}")

        for p, opts in enumerate(valid_piv_bytes):
            chars_str = ", ".join(style(f"'{chr(b)}'", STYLE_CYAN) for b in opts)
            has_trivial = any(p < len(d) and d[p] == 0 for d in diffs.values())
            leak_note = f"  {style('⟹ trivial leakage (⊕ = 0)', STYLE_YELLOW)}" if has_trivial else ""
            print(f"      - [byte = {p + 1}]: m{piv_num}^({iv_tag})[{p + 1}] ∈ {{{chars_str}}}{leak_note}")
        print()

        # Step 3: Recover PRS = c_pivot ^ m_pivot and decrypt all ciphertexts in the group
        for piv_tuple in itertools.product(*valid_piv_bytes):
            mpiv = bytes(piv_tuple)
            piv_ascii = bytes_to_ascii(mpiv)
            quoted_piv = f'"{piv_ascii}"'
            piv_label = (
                f"Deduced {style(f'm{piv_num}^({iv_tag})', STYLE_CYAN)} = "
                f"{style(quoted_piv, STYLE_CYAN)} ({len(mpiv)}B)"
            )
            print_aligned_bytes("      ", piv_label, mpiv, show_ascii=True, value_style=STYLE_CYAN)

            prs = bytes(cpiv[p] ^ mpiv[p] for p in range(len(cpiv)))
            plains = [
                bytes(ct[p] ^ prs[p] for p in range(len(ct)))
                for ct in grp.ciphers
            ]
            labels = [mt.label for mt in assignment]
            solutions.append(IVSolution(prs=prs, plaintexts=plains, type_labels=labels))

            print(
                f"  [Step 3] Recover {style(f'PRS^({iv_tag})', STYLE_GREEN)} = "
                f"c{piv_num}^({iv_tag}) ⊕ {style(f'm{piv_num}^({iv_tag})', STYLE_CYAN)} "
                f"& decrypt messages (Solution #{len(solutions)}):\n"
            )
            _print_xor_table(
                "    ",
                f"PRS^({iv_tag}) = c{piv_num} ⊕ m{piv_num}",
                (f"c{piv_num}^({iv_tag})", cpiv),
                (f"m{piv_num}^({iv_tag})", mpiv),
                (f"PRS^({iv_tag})", prs),
                result_style=STYLE_GREEN,
                highlight_zero_leakage=False,
            )
            _print_iv_summary_tables("    ", grp.index, prs, grp.ciphers, plains)

    if not solutions:
        raise SolverError(
            "Solver error",
            f"IV_{grp.index} group",
            "no valid plaintext assignment found",
        )

    return solutions


def _print_global_summary_table(groups: list[IVGroup], all_sols: list[list[IVSolution]]) -> None:
    max_ciphers = max(len(g.ciphers) for g in groups)

    print("═" * 76)
    print("Summary Results & Secret Message Revelation")
    print("═" * 76)

    headers = ["IV"] + [f"m{sub(j + 1)}^(IVᵢ)" for j in range(max_ciphers)] + ["PRS^(IVᵢ) (ASCII)"]
    rows: list[list[str] | None] = []

    for g_idx, (grp, sols) in enumerate(zip(groups, all_sols)):
        if g_idx > 0:
            rows.append(None)
        for s_idx, sol in enumerate(sols):
            iv_col = style(f"IV{sub(grp.index)}", STYLE_CYAN) if s_idx == 0 else ""
            msg_cols: list[str] = []
            for j in range(max_ciphers):
                if j < len(sol.plaintexts):
                    asc = bytes_to_ascii(sol.plaintexts[j])
                    msg_cols.append(style(f"{asc} (type '{sol.type_labels[j]}')", STYLE_MAGENTA))
                else:
                    msg_cols.append("-")

            prs_str = bytes_to_ascii(sol.prs)
            if s_idx == 0:
                prs_col = style(prs_str, STYLE_GREEN)
            else:
                prs_col = f"{style(prs_str, STYLE_YELLOW)} {style('(alt)', STYLE_DIM)}"
            rows.append([iv_col, *msg_cols, prs_col])

    print_box_table("  ", headers, rows)


def decipher_dataset(ds: IVDataset) -> list[list[IVSolution]]:
    # Solve each IV group, display the summary table, and concatenate recovered PRS segments
    if not ds.types or not ds.groups:
        raise SolverError("Value error", "decipher_dataset", "empty dataset")

    all_sols: list[list[IVSolution]] = []
    for grp in ds.groups:
        all_sols.append(_solve_iv_group(ds, grp))

    _print_global_summary_table(ds.groups, all_sols)

    prs_chain = " ∥ ".join(style(f"PRS^(IV{sub(g.index)})", STYLE_GREEN) for g in ds.groups)
    print(f"Concatenated Secret Message (PRS = {prs_chain}):\n")

    for idx, combo in enumerate(itertools.product(*(sols for sols in all_sols)), start=1):
        secret = b"".join(sol.prs for sol in combo)
        secret_ascii = bytes_to_ascii(secret)
        parts = " ∥ ".join(style(f'"{bytes_to_ascii(sol.prs)}"', STYLE_GREEN) for sol in combo)
        quoted_secret = f'"{secret_ascii}"'
        print(
            f"  Candidate #{idx}: PRS = {prs_chain} = {parts} = "
            f"{style(quoted_secret, STYLE_GREEN)}\n"
        )
        print_aligned_bytes(
            "    ",
            f"PRS ({len(secret)}B)",
            secret,
            show_ascii=True,
            value_style=STYLE_GREEN,
        )

    print(f"Dataset: Deciphered ({len(all_sols)}/{len(ds.groups)} IV group(s) solved)")
    return all_sols