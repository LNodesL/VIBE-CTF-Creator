# VIBE CTF — Challenge Generator

Generates **30 unique CTF challenges** (3 per type) where flags are hidden inside compiled programs. Each run creates new flags and new binaries. Output is one folder per challenge with Unix and Windows builds and a README with exact solve instructions.

## Quick start

```bash
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt   # optional; no pip deps required
python3 generator.py
```

This will:

1. Generate **30** challenges in `challenges/01/` … `challenges/30/`
2. Each folder has: `unix/challenge`, `windows/challenge.exe`, `README.md`, `flag.txt`, `source.c`
3. Write all flags to `challenges/flags.txt` (organizers only)

**Requirements**

- **Python:** 3.6+ (see `requirements.txt`; no third-party pip packages).
- **Build:** `gcc` for Unix binaries.
- **Windows .exe (cross-compile from macOS/Linux):** [MinGW-w64](https://www.mingw-w64.org/) (e.g. `brew install mingw-w64`). On Windows, use MinGW or MSVC `gcc` in PATH; the generator copies the native build into `windows/`.

## The 10 challenge types (3 each → 30 challenges)

| Type | Format | Challenges |
|------|--------|------------|
| Plain string | `strings` or grep in binary | 01, 02, 03 |
| XOR (single-byte key) | Find key + encoded bytes, decode | 04, 05, 06 |
| Base64 | Find base64 blob, decode | 07, 08, 09 |
| Hex | Find hex string, decode to ASCII | 10, 11, 12 |
| ROT13 | Find encoded string, ROT13 decode | 13, 14, 15 |
| Split | Two byte arrays, concatenate | 16, 17, 18 |
| Constructed | Built on stack; debugger/trace | 19, 20, 21 |
| Reversed | Find string, reverse it | 22, 23, 24 |
| Password | Password in binary; flag XOR-encoded | 25, 26, 27 |
| Algorithm | Add/subtract constant (DELTA) | 28, 29, 30 |

Exact **how to solve** steps are in each challenge’s **README** (`challenges/<id>/README.md`).

## Layout after generation

```
VIBE_CTFs/
├── generator.py
├── requirements.txt
├── README.md
└── challenges/
    ├── flags.txt              # All 30 flags (organizers only)
    ├── 01/
    │   ├── README.md           # Solve instructions for this challenge
    │   ├── flag.txt            # Flag for this challenge (organizers only)
    │   ├── source.c            # Generated C source
    │   ├── unix/
    │   │   └── challenge       # ELF binary (Linux/macOS)
    │   └── windows/
    │       └── challenge.exe
    ├── 02/
    │   └── ...
    └── 30/
        └── ...
```

## Regenerating

Run `python3 generator.py` again. New random flags and binaries are produced; all 30 challenge folders are overwritten.

## Distributing

- Give players **one folder per challenge** (e.g. `challenges/07/`) but **remove** `flag.txt` and optionally `source.c` from the copy. Include `unix/`, `windows/`, and `README.md`.
- Or zip each `challenges/<id>/` (without `flag.txt` and maybe without `source.c`) and publish the archives.
- Master list: keep `challenges/flags.txt` private.
