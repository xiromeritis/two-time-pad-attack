# CLI entry point for loading, displaying, and deciphering Two-Time Pad datasets.

from pathlib import Path
import sys

from decipher import (
    STYLE_CYAN,
    STYLE_DIM,
    STYLE_MAGENTA,
    SolverError,
    decipher_dataset,
    print_box_table,
    style,
    sub,
)
from parser import IVDataset, ParseError, parse_data


def _default_data_path() -> str:
    # Resolve data/data.json relative to the project root regardless of working directory
    rel_path = Path("data") / "data.json"
    if rel_path.exists():
        return str(rel_path)
    return str(Path(__file__).resolve().parent.parent / "data" / "data.json")


def configure_utf8_streams() -> None:
    # Ensure UTF-8 output on Windows terminals for subscripts and box-drawing characters
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8")


def print_msg_types(ds: IVDataset) -> None:
    # Display plaintext format types in ASCII/Decimal and Binary tables
    print("═" * 76)
    print(f"Parsed {len(ds.types)} Plaintext Message Format Types")
    print("═" * 76)

    max_pos = max(len(mt.positions) for mt in ds.types)
    byte_headers = [f"[byte = {p + 1}]" for p in range(max_pos)]

    ascii_rows: list[list[str] | None] = []
    for mt in ds.types:
        cells: list[str] = []
        for p in range(max_pos):
            if p >= len(mt.positions):
                cells.append("-")
                continue
            allowed = mt.positions[p]
            if len(allowed) == 1:
                b = allowed[0]
                cells.append(f"'{chr(b)}' = ({b})₁₀")
            else:
                items = ", ".join(f"'{chr(b)}' = ({b})₁₀" for b in allowed)
                cells.append(f"{{{items}}}")
        ascii_rows.append([style(f"Type '{mt.label}'", STYLE_MAGENTA), *cells])

    print_box_table("  ", ["ASCII / Decimal", *byte_headers], ascii_rows)

    bin_rows: list[list[str] | None] = []
    for mt in ds.types:
        cells = []
        for p in range(max_pos):
            if p >= len(mt.positions):
                cells.append("-")
                continue
            allowed = mt.positions[p]
            if len(allowed) == 1:
                cells.append(f"({allowed[0]:08b})₂")
            else:
                items = ", ".join(f"({b:08b})₂" for b in allowed)
                cells.append(f"{{{items}}}")
        bin_rows.append([style(f"Type '{mt.label}'", STYLE_MAGENTA), *cells])

    print_box_table("  ", ["Binary (0b)", *byte_headers], bin_rows)


def print_ivs(ds: IVDataset) -> None:
    # Display grouped ciphertexts in aligned binary and decimal rows
    print("═" * 76)
    print(f"Parsed {len(ds.groups)} IV Groups")
    print("═" * 76)

    for grp in ds.groups:
        iv_tag = f"IV{sub(grp.index)}"
        max_bytes = max(len(c) for c in grp.ciphers)
        headers = [
            f"{style(iv_tag, STYLE_CYAN)} ({len(grp.ciphers)} ciphertexts)",
            *[f"[byte = {p + 1}]" for p in range(max_bytes)],
        ]

        rows: list[list[str] | None] = []
        for j, c in enumerate(grp.ciphers):
            if j > 0:
                rows.append(None)
            c_label = f"c{sub(j + 1)}^({iv_tag})"
            bin_cells = [
                f"({c[p]:08b})₂" if p < len(c) else "-"
                for p in range(max_bytes)
            ]
            dec_cells = [
                style(f"({c[p]})₁₀", STYLE_DIM) if p < len(c) else "-"
                for p in range(max_bytes)
            ]
            rows.append([f"{c_label} (0b)", *bin_cells])
            rows.append([style(f"{c_label} (10)", STYLE_DIM), *dec_cells])

        print_box_table("  ", headers, rows)


def print_data(ds: IVDataset) -> None:
    print_msg_types(ds)
    print_ivs(ds)


def main() -> int:
    configure_utf8_streams()
    path = sys.argv[1] if len(sys.argv) > 1 else _default_data_path()

    try:
        dataset = parse_data(path)
        print_data(dataset)
        decipher_dataset(dataset)
    except (ParseError, SolverError) as exc:
        print(exc, file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())