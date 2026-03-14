#!/usr/bin/env python3
"""
VIBE CTF Challenge Generator — produces 30 unique compiled challenges (3 per type) with hidden flags.
Output: challenges/<01-30>/ with unix/challenge, windows/challenge.exe, README (solve steps), flag.txt.
"""

import base64
import random
import shutil
import string
import subprocess
import sys
from pathlib import Path

# Flag prefix for all challenges
FLAG_PREFIX = "VIBE_CTF{"
FLAG_SUFFIX = "}"


def random_flag_content(length=16):
    """Generate random alphanumeric flag content."""
    return "".join(random.choices(string.ascii_letters + string.digits, k=length))


def generate_flag():
    """Generate a full flag string."""
    return f"{FLAG_PREFIX}{random_flag_content()}{FLAG_SUFFIX}"


# ---------------------------------------------------------------------------
# Challenge 1: Plain string — flag in binary (strings/grep)
# ---------------------------------------------------------------------------
def challenge_01_plain(flag: str) -> str:
    return f'''#include <stdio.h>
#include <string.h>
#include <stdlib.h>

int main() {{
    const char *secret = "{flag}";
    char input[256];
    printf("Enter the flag to verify: ");
    fflush(stdout);
    if (!fgets(input, sizeof(input), stdin)) {{ fflush(stdout); exit(1); }}
    input[strcspn(input, "\\n")] = 0;
    if (strcmp(input, secret) == 0) {{
        printf("Correct! Flag: %s\\n", secret);
        fflush(stdout);
        exit(0);
    }}
    printf("Wrong. Keep looking.\\n");
    fflush(stdout);
    exit(1);
}}
'''


# ---------------------------------------------------------------------------
# Challenge 2: XOR with single-byte key
# ---------------------------------------------------------------------------
def challenge_02_xor(flag: str) -> str:
    key = random.randint(1, 255)
    encoded = ", ".join(str(ord(c) ^ key) for c in flag)
    return f'''#include <stdio.h>
#include <string.h>
#include <stdlib.h>

int main() {{
    unsigned char enc[] = {{ {encoded} }};
    unsigned char key = {key};
    char secret[{len(flag) + 1}];
    for (int i = 0; i < {len(flag)}; i++) secret[i] = enc[i] ^ key;
    secret[{len(flag)}] = '\\0';

    char input[256];
    printf("Key check: ");
    fflush(stdout);
    if (!fgets(input, sizeof(input), stdin)) {{ fflush(stdout); exit(1); }}
    input[strcspn(input, "\\n")] = 0;
    if (strcmp(input, secret) == 0) {{
        printf("Correct! %%s\\n", secret);
        fflush(stdout);
        exit(0);
    }}
    printf("Invalid.\\n");
    fflush(stdout);
    exit(1);
}}
'''


# ---------------------------------------------------------------------------
# Challenge 3: Base64 encoded in binary
# ---------------------------------------------------------------------------
def challenge_03_base64(flag: str) -> str:
    b64 = base64.b64encode(flag.encode()).decode()
    # Escape quotes for C
    b64_c = b64.replace('\\', '\\\\').replace('"', '\\"')
    return f'''#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static char *b64decode(const char *in) {{
    static char out[256];
    unsigned char buf[256];
    size_t i, j = 0, n = 0;
    static const char T[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (i = 0; in[i]; i++) {{
        int v = (int)(strchr(T, in[i]) - T);
        if (v < 0) continue;
        switch (i % 4) {{
            case 0: buf[n] = v << 2; break;
            case 1: buf[n++] |= v >> 4; buf[n] = (v & 15) << 4; break;
            case 2: buf[n++] |= v >> 2; buf[n] = (v & 3) << 6; break;
            case 3: buf[n++] |= v; break;
        }}
    }}
    buf[n] = '\\0';
    for (j = 0; j < n; j++) out[j] = buf[j];
    out[n] = '\\0';
    return out;
}}

int main() {{
    const char *encoded = "{b64_c}";
    char *secret = b64decode(encoded);
    char input[256];
    printf("Verify flag: ");
    fflush(stdout);
    if (!fgets(input, sizeof(input), stdin)) {{ fflush(stdout); exit(1); }}
    input[strcspn(input, "\\n")] = 0;
    if (strcmp(input, secret) == 0) {{
        printf("Correct! %%s\\n", secret);
        fflush(stdout);
        exit(0);
    }}
    printf("Nope.\\n");
    fflush(stdout);
    exit(1);
}}
'''


# ---------------------------------------------------------------------------
# Challenge 4: Hex string stored in binary (ASCII hex digits, decode at runtime)
# ---------------------------------------------------------------------------
def challenge_04_hex(flag: str) -> str:
    hex_str = flag.encode().hex()
    hex_c = hex_str.replace('\\', '\\\\').replace('"', '\\"')
    return f'''#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>

void hex_to_str(const char *hexstr, char *out, size_t max) {{
    size_t j = 0;
    for (size_t i = 0; hexstr[i] && hexstr[i+1] && j < max; i += 2) {{
        char a = hexstr[i], b = hexstr[i+1];
        if (!isxdigit((unsigned char)a) || !isxdigit((unsigned char)b)) break;
        int hi = isdigit(a) ? a - '0' : (tolower((unsigned char)a) - 'a' + 10);
        int lo = isdigit(b) ? b - '0' : (tolower((unsigned char)b) - 'a' + 10);
        out[j++] = (char)((hi << 4) | lo);
    }}
    out[j] = '\\0';
}}

int main() {{
    const char *hex_encoded = "{hex_c}";
    char secret[256];
    hex_to_str(hex_encoded, secret, sizeof(secret) - 1);

    char input[256];
    printf("Flag? ");
    fflush(stdout);
    if (!fgets(input, sizeof(input), stdin)) {{ fflush(stdout); exit(1); }}
    input[strcspn(input, "\\n")] = 0;
    if (strcmp(input, secret) == 0) {{
        printf("Correct! %%s\\n", secret);
        fflush(stdout);
        exit(0);
    }}
    printf("Wrong.\\n");
    fflush(stdout);
    exit(1);
}}
'''


# ---------------------------------------------------------------------------
# Challenge 5: ROT13
# ---------------------------------------------------------------------------
def challenge_05_rot13(flag: str) -> str:
    def rot13(s):
        out = []
        for c in s:
            if 'a' <= c <= 'z':
                out.append(chr((ord(c) - ord('a') + 13) % 26 + ord('a')))
            elif 'A' <= c <= 'Z':
                out.append(chr((ord(c) - ord('A') + 13) % 26 + ord('A')))
            else:
                out.append(c)
        return "".join(out)
    encoded = rot13(flag)
    escaped = encoded.replace('\\', '\\\\').replace('"', '\\"')
    return f'''#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>

void rot13(char *s) {{
    for (; *s; s++) {{
        if (*s >= 'a' && *s <= 'z') *s = (char)((*s - 'a' + 13) % 26 + 'a');
        else if (*s >= 'A' && *s <= 'Z') *s = (char)((*s - 'A' + 13) % 26 + 'A');
    }}
}}

int main() {{
    char secret[] = "{escaped}";
    rot13(secret);

    char input[256];
    printf("Enter flag: ");
    fflush(stdout);
    if (!fgets(input, sizeof(input), stdin)) {{ fflush(stdout); exit(1); }}
    input[strcspn(input, "\\n")] = 0;
    if (strcmp(input, secret) == 0) {{
        printf("Correct! %%s\\n", secret);
        fflush(stdout);
        exit(0);
    }}
    printf("Incorrect.\\n");
    fflush(stdout);
    exit(1);
}}
'''


# ---------------------------------------------------------------------------
# Challenge 6: Split across multiple buffers, reassembled
# ---------------------------------------------------------------------------
def challenge_06_split(flag: str) -> str:
    mid = len(flag) // 2
    p1 = flag[:mid]
    p2 = flag[mid:]
    e1 = ", ".join(str(ord(c)) for c in p1)
    e2 = ", ".join(str(ord(c)) for c in p2)
    return f'''#include <stdio.h>
#include <string.h>
#include <stdlib.h>

int main() {{
    unsigned char a[] = {{ {e1} }};
    unsigned char b[] = {{ {e2} }};
    char secret[256];
    int i, j = 0;
    for (i = 0; i < (int)(sizeof(a)); i++) secret[j++] = (char)a[i];
    for (i = 0; i < (int)(sizeof(b)); i++) secret[j++] = (char)b[i];
    secret[j] = '\\0';

    char input[256];
    printf("Flag: ");
    fflush(stdout);
    if (!fgets(input, sizeof(input), stdin)) {{ fflush(stdout); exit(1); }}
    input[strcspn(input, "\\n")] = 0;
    if (strcmp(input, secret) == 0) {{
        printf("Correct! %%s\\n", secret);
        fflush(stdout);
        exit(0);
    }}
    printf("No.\\n");
    fflush(stdout);
    exit(1);
}}
'''


# ---------------------------------------------------------------------------
# Challenge 7: Built on stack at runtime (no single contiguous string)
# ---------------------------------------------------------------------------
def challenge_07_constructed(flag: str) -> str:
    assigns = "; ".join(f"secret[{i}] = '{c}'" for i, c in enumerate(flag))
    return f'''#include <stdio.h>
#include <string.h>
#include <stdlib.h>

int main() {{
    char secret[{len(flag) + 1}];
    {assigns};
    secret[{len(flag)}] = '\\0';

    char input[256];
    printf("Guess: ");
    fflush(stdout);
    if (!fgets(input, sizeof(input), stdin)) {{ fflush(stdout); exit(1); }}
    input[strcspn(input, "\\n")] = 0;
    if (strcmp(input, secret) == 0) {{
        printf("Correct! %%s\\n", secret);
        fflush(stdout);
        exit(0);
    }}
    printf("Wrong.\\n");
    fflush(stdout);
    exit(1);
}}
'''


# ---------------------------------------------------------------------------
# Challenge 8: Reversed string in binary
# ---------------------------------------------------------------------------
def challenge_08_reversed(flag: str) -> str:
    rev = flag[::-1]
    escaped = rev.replace('\\', '\\\\').replace('"', '\\"')
    return f'''#include <stdio.h>
#include <string.h>
#include <stdlib.h>

int main() {{
    char enc[] = "{escaped}";
    char secret[256];
    int n = (int)strlen(enc);
    for (int i = 0; i < n; i++) secret[i] = enc[n - 1 - i];
    secret[n] = '\\0';

    char input[256];
    printf("Flag: ");
    fflush(stdout);
    if (!fgets(input, sizeof(input), stdin)) {{ fflush(stdout); exit(1); }}
    input[strcspn(input, "\\n")] = 0;
    if (strcmp(input, secret) == 0) {{
        printf("Correct! %%s\\n", secret);
        fflush(stdout);
        exit(0);
    }}
    printf("Nope.\\n");
    fflush(stdout);
    exit(1);
}}
'''


# ---------------------------------------------------------------------------
# Challenge 9: Password unlocks comparison (password in binary, flag derived)
# ---------------------------------------------------------------------------
def challenge_09_password(flag: str) -> str:
    # Simple "password" that when verified prints flag (flag still in binary, obfuscated)
    pw = "open_sesame_" + random_flag_content(6)
    xor_key = random.randint(1, 254)
    enc = ", ".join(str(ord(c) ^ xor_key) for c in flag)
    return f'''#include <stdio.h>
#include <string.h>
#include <stdlib.h>

int main() {{
    const char *pass = "{pw}";
    unsigned char enc[] = {{ {enc} }};
    unsigned char k = {xor_key};
    char flag[256];
    int i;
    for (i = 0; i < (int)(sizeof(enc)); i++) flag[i] = (char)(enc[i] ^ k);
    flag[i] = '\\0';

    char input[256];
    printf("Password: ");
    fflush(stdout);
    if (!fgets(input, sizeof(input), stdin)) {{ fflush(stdout); exit(1); }}
    input[strcspn(input, "\\n")] = 0;
    if (strcmp(input, pass) == 0) {{
        printf("Access granted. Flag: %%s\\n", flag);
        fflush(stdout);
        exit(0);
    }}
    printf("Access denied.\\n");
    fflush(stdout);
    exit(1);
}}
'''


# ---------------------------------------------------------------------------
# Challenge 10: Simple algorithm (add constant modulo 256, then subtract)
# ---------------------------------------------------------------------------
def challenge_10_algorithm(flag: str) -> str:
    delta = random.randint(7, 47)
    encoded = ", ".join(str((ord(c) + delta) & 0xFF) for c in flag)
    return f'''#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define DELTA {delta}

int main() {{
    unsigned char enc[] = {{ {encoded} }};
    char secret[256];
    int i;
    for (i = 0; i < (int)(sizeof(enc)); i++)
        secret[i] = (char)((enc[i] - DELTA + 256) & 0xFF);
    secret[i] = '\\0';

    char input[256];
    printf("Flag: ");
    fflush(stdout);
    if (!fgets(input, sizeof(input), stdin)) {{ fflush(stdout); exit(1); }}
    input[strcspn(input, "\\n")] = 0;
    if (strcmp(input, secret) == 0) {{
        printf("Correct! %%s\\n", secret);
        fflush(stdout);
        exit(0);
    }}
    printf("Incorrect.\\n");
    fflush(stdout);
    exit(1);
}}
'''


CHALLENGES = [
    ("01_plain", "Plain string in binary (strings/grep)", challenge_01_plain),
    ("02_xor", "XOR with single-byte key", challenge_02_xor),
    ("03_base64", "Base64-encoded in binary", challenge_03_base64),
    ("04_hex", "Hex-encoded bytes in binary", challenge_04_hex),
    ("05_rot13", "ROT13 encoded", challenge_05_rot13),
    ("06_split", "Split across two buffers", challenge_06_split),
    ("07_constructed", "Built on stack at runtime", challenge_07_constructed),
    ("08_reversed", "Reversed string", challenge_08_reversed),
    ("09_password", "Password-protected (password in binary)", challenge_09_password),
    ("10_algorithm", "Add/subtract constant algorithm", challenge_10_algorithm),
]

# Exact solve instructions per challenge type (used in each challenge's README).
SOLVE_INSTRUCTIONS = {
    "01_plain": """## How to solve

The flag is stored as a **plain string** inside the binary.

1. **Linux/macOS:** Run `strings unix/challenge` (or `strings windows/challenge.exe` on Windows) and look for text matching `VIBE_CTF{...}`.
2. **Alternative:** Open the binary in a hex editor or use `grep -a "VIBE_CTF" unix/challenge`.
3. Submit the full flag string (including `VIBE_CTF{` and `}`).
""",
    "02_xor": """## How to solve

The flag is **XOR-encoded** with a single-byte key. The encoded bytes and the key are both in the binary.

1. Find the **key**: a small integer (1–255) used in the binary (look for a constant or array of XOR results).
2. Find the **encoded byte array**: a list of integers in the binary (e.g. in `.rodata` or near the key).
3. Decode: for each byte `b`, the flag character is `b XOR key`. In Python: `bytes(b ^ key for b in enc).decode()`.
4. Submit the decoded flag.
""",
    "03_base64": """## How to solve

The flag is stored as a **Base64-encoded** string in the binary.

1. Run `strings unix/challenge` (or the Windows executable) and look for a long alphanumeric string (possibly ending in `=` or `==`). Base64 uses A–Z, a–z, 0–9, `+`, `/`.
2. Decode the string: `echo -n "PASTE_STRING" | base64 -d` (Linux/macOS) or use an online decoder / Python: `import base64; base64.b64decode("PASTE_STRING").decode()`.
3. Submit the decoded flag.
""",
    "04_hex": """## How to solve

The flag is stored as a **hex-encoded** ASCII string (e.g. `426f726f...` for "Bro...").

1. Run `strings unix/challenge` and look for a long string of hex digits (0–9, a–f).
2. Decode hex to text: `echo "PASTE_HEX" | xxd -r -p` or Python: `bytes.fromhex("PASTE_HEX").decode()`.
3. Submit the decoded flag.
""",
    "05_rot13": """## How to solve

The flag is stored **ROT13-encoded** in the binary (each letter shifted by 13).

1. Run `strings unix/challenge` and find a string that looks like a mangled flag (e.g. `OebgureubaqPGS{...}`).
2. Decode ROT13: Linux/macOS: `echo "PASTE" | tr 'A-Za-z' 'N-ZA-Mn-za-m'`, or Python: `import codecs; codecs.decode("PASTE", "rot13")`.
3. Submit the decoded flag.
""",
    "06_split": """## How to solve

The flag is **split into two byte arrays** and reassembled at runtime.

1. Open the binary in a disassembler (e.g. Ghidra, IDA) or inspect with `objdump -s -j .rodata unix/challenge`.
2. Find two arrays of small integers (0–255); they are often adjacent or in the same section.
3. Concatenate the bytes in order: first array, then second array. Convert to a string (e.g. Python: `bytes(arr1 + arr2).decode()`).
4. Submit the resulting flag.
""",
    "07_constructed": """## How to solve

The flag is **built on the stack at runtime** (no single contiguous string in the binary).

1. Run the program under a debugger (e.g. GDB, x64dbg) and set a breakpoint just before the comparison or before `printf("Correct!")`.
2. Alternatively, trace in a disassembler to find where bytes are written into a buffer (e.g. `mov` into stack).
3. After the buffer is fully built, inspect that memory (e.g. GDB: `x/s $rsp` or similar) to read the flag.
4. Submit the flag.
""",
    "08_reversed": """## How to solve

The flag is stored **reversed** in the binary (e.g. `}9iHbO8xhnHGjini1{FTCrehtorB`).

1. Run `strings unix/challenge` and look for a string that starts with `}` and ends with `F` (or similar)—the reverse of `VIBE_CTF{...}`.
2. Reverse the string: Python: `"PASTE"[::-1]`, or output character by character in reverse.
3. Submit the reversed (correct) flag.
""",
    "09_password": """## How to solve

A **password** is stored in the binary; entering it causes the program to print the flag. The flag itself is XOR-encoded.

1. Find the **password**: run `strings unix/challenge` and look for a plausible password string (e.g. `open_sesame_...`).
2. Run the program and enter that password to get the flag printed.
3. **Alternatively:** find the XOR-encoded flag bytes and the key in the binary, decode as in the XOR challenge type, and submit without running the program.
4. Submit the flag (format `VIBE_CTF{...}`).
""",
    "10_algorithm": """## How to solve

The flag is encoded with a **simple algorithm**: each byte has a constant added (mod 256). A `DELTA` (or similar) constant is in the binary.

1. In a disassembler or with `objdump`, find the **encoded byte array** and the **DELTA** (or additive constant).
2. Decode: for each byte `b`, flag byte = `(b - DELTA + 256) % 256`. Python: `bytes((b - delta) % 256 for b in enc).decode()`.
3. Submit the decoded flag.
""",
}


def main():
    out_dir = Path(__file__).parent / "challenges"
    out_dir.mkdir(parents=True, exist_ok=True)
    flags_list = []
    N_CHALLENGES = 30
    challenges_per_type = 3

    # Resolve MinGW once for Windows builds (non-Windows only)
    mingw_cmd = None
    if sys.platform != "win32":
        for mingw in ("x86_64-w64-mingw32-gcc", "i686-w64-mingw32-gcc"):
            try:
                r = subprocess.run([mingw, "--version"], capture_output=True, timeout=5)
            except (FileNotFoundError, subprocess.TimeoutExpired):
                continue
            if r.returncode == 0:
                mingw_cmd = mingw
                break

    print(f"Generating {N_CHALLENGES} CTF challenges (3 per type)...")
    for i in range(1, N_CHALLENGES + 1):
        cid = f"{i:02d}"
        type_idx = (i - 1) // challenges_per_type
        type_name, desc, gen = CHALLENGES[type_idx]

        challenge_dir = out_dir / cid
        unix_dir = challenge_dir / "unix"
        windows_dir = challenge_dir / "windows"
        unix_dir.mkdir(parents=True, exist_ok=True)
        windows_dir.mkdir(parents=True, exist_ok=True)

        flag = generate_flag()
        flags_list.append(f"{cid}: {flag}")

        (challenge_dir / "flag.txt").write_text(flag + "\n", encoding="utf-8")
        readme = f"# Challenge {cid}\n\n**Type:** {desc}\n\n"
        readme += SOLVE_INSTRUCTIONS.get(type_name, "See main README for hints.\n")
        (challenge_dir / "README.md").write_text(readme, encoding="utf-8")

        src_file = challenge_dir / "source.c"
        src_file.write_text(gen(flag), encoding="utf-8")

        exe_unix = unix_dir / "challenge"
        if sys.platform == "win32":
            exe_unix = unix_dir / "challenge.exe"
        cmd = ["gcc", "-o", str(exe_unix), "-Wall", str(src_file)]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            print(f"  FAIL {cid} (unix): {r.stderr}")
        else:
            print(f"  OK   {cid} -> {cid}/unix/challenge")

        if mingw_cmd:
            exe_win = windows_dir / "challenge.exe"
            cmd_win = [mingw_cmd, "-o", str(exe_win), "-Wall", str(src_file), "-static"]
            r = subprocess.run(cmd_win, capture_output=True, text=True)
            if r.returncode != 0:
                print(f"        FAIL {cid} (windows): {r.stderr}")
            else:
                print(f"        OK   {cid} -> {cid}/windows/challenge.exe")
        elif sys.platform == "win32":
            exe_win = windows_dir / "challenge.exe"
            if exe_unix.exists():
                shutil.copy(exe_unix, exe_win)
                print(f"        OK   {cid} -> {cid}/windows/challenge.exe (copy)")

    (out_dir / "flags.txt").write_text("\n".join(flags_list), encoding="utf-8")
    print(f"\nFlags saved to {out_dir / 'flags.txt'}")

    if not mingw_cmd and sys.platform != "win32":
        print("Windows .exe: skipped (install mingw-w64, e.g. brew install mingw-w64)")

    print(f"\nDone. Layout: challenges/<01-30>/unix/challenge, .../windows/challenge.exe, README.md, flag.txt")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
