# Stream Cipher Cryptanalysis — Two-Time Pad Attack

[![Python Build](https://img.shields.io/github/actions/workflow/status/Xiromeritis/two-time-pad-attack/python-app.yml?style=for-the-badge&label=Python%20Build)](https://github.com/Xiromeritis/two-time-pad-attack/actions/workflows/python-app.yml)
![License](https://img.shields.io/badge/License-MIT-darkred?style=for-the-badge)

**Cryptography University Semester Project**

*Department of Informatics & Telematics,*

*Harokopio University of Athens*

---
A modular **Python 3** cryptanalysis tool that exploits **Pseudo-Random Sequence (PRS) / keystream reuse** across ciphertexts encrypted under the same Initialization Vector ($IV$). Given known per-byte character constraints for candidate plaintext formats, the solver algebraically eliminates the keystream, deduces the plaintexts byte-by-byte, recovers each $PRS^{(IV_i)}$, and reconstructs the concatenated secret message.

For the full step-by-step mathematical derivation and manual analysis, see [`DOCUMENTATION-GR.md`](DOCUMENTATION-GR.md).

---

## Project structure

```text
two-time-pad-attack/
├── data/
│   └── data.json           # Input message format types and IV ciphertext groups
├── docs/
│   ├── md/
│   │   ├── DOCUMENTATION-GR.md     # Complete theoretical & mathematical analysis (Greek)
    │   └── ASSIGNMENT-GR.md        # Given assignment prompt
│   ├── pdf/
├── src/
│   ├── parser.py           # JSON loader and strict schema, type, and value validator
│   ├── decipher.py         # 3-step algebraic solver and adaptive UTF-8 table renderer
│   ├── main.py             # CLI entry point
│   └── test_errors.py      # Automated unit test suite (unittest)
└── README.md
```

---

## Requirements

- [**Python 3.10 or newer**](https://www.python.org/downloads/)
- Uses only the Python standard library (`json`, `pathlib`, `itertools`, `dataclasses`, `shutil`, `unittest`) — no external packages required.

---

## Usage

After cloning or extracting the `.zip` file, run all commands from the project root directory (`two-time-pad-attack/`):

- If cloned:

```bash
cd two-time-pad-attack/
```

- If downloaded and extracted:

```bash
cd two-time-pad-attack-master/
```

### 1. Run with the default dataset (`data/data.json`)

- Linux / mac0S
```bash
python3 src/main.py
```

- Windows

```bash
py src/main.py
```

### 2. Run with a custom JSON dataset

- Linux / mac0S
```bash
python3 src/main.py path/to/custom.json
```

- Windows

```bash
py src/main.py path/to/custom.json
```

### 3. Run the automated test suite

Executes all 18 unit tests covering I/O, JSON syntax, schema, type, and value validation errors, as well as end-to-end recovery of `"CryptoRules*"`:

- Linux / mac0S
```bash
python3 -m unittest discover -s src -v
```

- Windows

```bash
py -m unittest discover -s src -v
```

---

## Input JSON format (`data/data.json`)

- **`message_types`**: Maps each message type label to an array of byte positions, where each position lists the allowed ASCII characters.
- **`ivs`**: An array of $IV$ groups, each containing a 1-based `"index"` string (`"1"`, `"2"`, ...) and a list of space-separated 8-bit binary `"ciphertexts"`.

```json
{
  "message_types": {
    "a": [ ["7"], ["3", "4"], ["5", "8"], ["!", "\"", "#"] ],
    "b": [ ["6"], ["1", "3"], ["5", "0"], ["$", "%", "&"] ],
    "c": [ ["1"], ["1", "9"], ["5", "9"], [":", ";"] ]
  },
  "ivs": [
    {
      "index": "1",
      "ciphertexts": [
        "01110101 01000011 01001001 01010110",
        "01110010 01000011 01000000 01001010",
        "01110100 01000001 01001100 01010001"
      ]
    }
  ]
}
```

---

## Cryptanalysis pipeline

For every $IV_i$ group, `src/decipher.py` executes three stages and prints formatted UTF-8 tables in the terminal:

1. **Keystream Elimination:** Computes pairwise ciphertext XORs ($c_j^{(IV_i)} \oplus c_{\text{ref}}^{(IV_i)} = m_j^{(IV_i)} \oplus m_{\text{ref}}^{(IV_i)}$) to cancel out the shared $PRS^{(IV_i)}$.
2. **Byte-by-Byte Deduction:** Evaluates valid message-type assignments via set intersection ($b \oplus \Delta_p$), automatically leveraging trivial leakages ($\oplus = 0$) and preserving multiple valid solutions when ambiguous (such as `"toRu"` and `"toRt"` in $IV_2$).
3. **PRS Recovery & Secret Revelation:** Computes $PRS^{(IV_i)} = c_{\text{ref}}^{(IV_i)} \oplus m_{\text{ref}}^{(IV_i)}$, decrypts all plaintexts $m_j^{(IV_i)} = c_j^{(IV_i)} \oplus PRS^{(IV_i)}$, and concatenates $PRS^{(IV_1)} \parallel PRS^{(IV_2)} \parallel \dots$ to reveal the final secret message.

---

## License

This project is open-source and available under the [**MIT License**](LICENSE) for academic and educational use.