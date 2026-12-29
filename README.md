# SigLab 1.0.0

[![CI](https://github.com/crackalove/siglab/actions/workflows/ci.yml/badge.svg)](https://github.com/crackalove/siglab/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/crackalove/siglab)](https://github.com/crackalove/siglab/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[English](README.md) | [Русский](README.ru.md)

SigLab is a native Windows x64 tool for finding array-of-bytes (AOB) patterns in
processes, modules and files, generating resilient x64 signatures with automatic
wildcards and automatic expansion, and verifying those signatures across files
or processes.

It ships as:

| Target | Output | Description |
| --- | --- | --- |
| `siglab_core` | static library | Pattern parser, scanner, x64 length decoder, signature generator, `.sig`/JSON serialization, read-only process access. No GUI dependencies. |
| `siglab` | `siglab.exe` | Console front-end. |
| `siglab-gui` | `siglab-gui.exe` | Win32 + GDI front-end (`WIN32` subsystem, no `.rc` resources). |
| `siglab_tests` | `siglab_tests.exe` | Self-contained test runner, no external framework. |

Everything is C++20, Unicode (`W` APIs, `UNICODE`/`_UNICODE`, `_WIN32_WINNT=0x0A00`)
and uses only the Windows SDK (Win32 API + GDI). There are no third-party
libraries, no NuGet/vcpkg packages, no ImGui/Qt/Boost/Capstone/Zydis.

![SigLab GUI](docs/screenshot.png)

*`siglab-gui.exe` on Windows 11: process filter, module scan, signature generation and verification of three files (`UNIQUE`, `UNIQUE`, `BROKEN`).*

---

## Quick start (prebuilt binaries)

Grab `SigLab-1.0.0-win64.zip` from the [Releases](https://github.com/crackalove/siglab/releases/latest)
page and unpack it anywhere. The archive contains:

```text
siglab.exe          console tool
siglab-gui.exe      Win32 GUI
siglab_tests.exe    self-test runner
README.md, README.ru.md, LICENSE
```

No MSVC runtime installer or other dependency is needed: the executables link
the C/C++ runtime statically and only import standard Windows DLLs (KERNEL32,
USER32, GDI32, COMCTL32, COMDLG32). The binaries are unsigned, so SmartScreen may show a
"Windows protected your PC" prompt — use "More info" → "Run anyway" if you trust
the source (or build them yourself with the commands below). A matching
`.zip.sha256` file is published next to the archive.

Try it in 30 seconds:

```powershell
.\siglab-gui.exe
# or, from a console:
.\siglab.exe --version
.\siglab.exe procs --filter explorer
.\siglab.exe scan --file C:\Windows\System32\notepad.exe --pattern "48 83 EC 28 E8 ?? ?? ?? ?? 48 83 C4 28"
```

> The test suite is included in the archive as well: `.\siglab_tests.exe`
> should print `53 test(s): 53 passed, 0 failed, 0 check failure(s)`.

---

## Requirements (building from source)

- Windows 10 or Windows 11, x64.
- Visual Studio 2022 (MSVC v143 toolset, tested with 14.44.35207) with the
  "Desktop development with C++" workload and a Windows 10/11 SDK
  (tested with 10.0.26100.0).
- CMake 3.20 or newer.

No other dependencies are needed to build, test or run SigLab.

---

## Repository layout

```text
CMakeLists.txt
README.md / README.ru.md
LICENSE
docs/screenshot.png
.github/workflows/ci.yml     # Windows CI: build, tests, CLI smoke, artifact, release on tags
include/siglab/
  pattern.hpp        # AOB pattern: parse, validate, match
  scanner.hpp        # buffer / region / process / file scanning
  process.hpp        # processes, modules, regions, read-only memory reads
  x64_length.hpp     # table-driven x86-64 instruction length decoder
  signature.hpp      # generation / expansion / scoring, wildcards
  sig_file.hpp       # SigLabSig v1 .sig and JSON reports
  string_util.hpp    # hex formatting, UTF-8/UTF-16 helpers, errors
src/core/            # implementation of siglab_core
src/cli/             # console siglab.exe
src/gui/             # Win32 + GDI siglab-gui.exe
tests/               # SIGLAB test runner + tests
```

---

## Building

From the repository root (`C:\Users\Timur\Downloads\siglab`):

```powershell
cmake -S . -B build -A x64
cmake --build build --config Release
```

Artifacts are written to `build\Release\`:

```text
siglab_core.lib
siglab.exe
siglab-gui.exe
siglab_tests.exe
```

Compiler options come from `CMakeLists.txt`: `/W4 /permissive- /utf-8 /Zc:__cplusplus /EHsc`,
C++20, static MSVC runtime (`/MT`), and `UNICODE _UNICODE _WIN32_WINNT=0x0A00 NOMINMAX`.

Run the test suite:

```powershell
.\build\Release\siglab_tests.exe
# or
ctest --test-dir build -C Release --output-on-failure
```

Exit code `0` means every test passed. The runner prints a summary line such as
`53 test(s): 53 passed, 0 failed, 0 check failure(s)`.

If your shell does not pick up `cmake` or `msbuild`, run the commands above from
a "Developer PowerShell for VS 2022" prompt.

---

## Quick start (CLI)

```text
siglab --help
siglab --version
siglab procs
siglab modules --pid 1234
siglab regions --pid 1234 --readable-only

siglab scan --pid 1234 --module game.exe --pattern "48 8B 05 ?? ?? ?? ?? 48 85 C0"
siglab scan --pid 1234 --all-regions --pattern-file out.sig --json out.json
siglab scan --file game.exe --pattern-file sig.txt

siglab gen --pid 1234 --address 0x7FF612345678 --instructions 8 --max-bytes 64
siglab gen --pid 1234 --module game.exe --rva 0x12345 --verify --json sig.json --sig out.sig

siglab verify --pattern-file out.sig --file v1.exe --file v2.exe
```

Exit codes: `0` on success, `2` on errors (bad arguments, access denied, missing
file, invalid pattern, and for `verify` any target that is broken, non-unique or
incompletely scanned). Errors go to stderr with a single readable line.

Hex addresses and RVAs are always printed as `0x%llX` (uppercase). JSON output
uses uppercase `0x` strings for addresses/RVAs and JSON numbers for counts.

---

## Typical workflow

A real scenario: a function inside a game module changes between patches, and
you want a signature that keeps matching after the update.

1. **Find the code.** Either you already know a byte pattern (for example from
   an older build or from `scan --file old.exe --pattern "..."`), or you find
   the module and RVA in the GUI/CLI:

   ```powershell
   siglab procs --filter game
   siglab modules --pid 1234
   siglab scan --pid 1234 --module game.exe --pattern "48 8B 05 ?? ?? ?? ?? 48 85 C0"
   ```

   The scan prints every hit with its absolute address, module and RVA. In the
   GUI: select the process, optionally type part of its name into the filter,
   select the module, type the pattern into **AOB pattern & scan results** and
   click **Search**.

2. **Generate a resilient signature at the interesting instruction.** Use the
   match's RVA (or absolute address) and let SigLab expand instructions until
   the pattern is unique inside the module:

   ```powershell
   siglab gen --pid 1234 --module game.exe --rva 0x13BA0 --instructions 8 --max-bytes 64 --verify --sig game_13BA0.sig --json game_13BA0.json
   ```

   RIP-relative displacements and relative `call`/`jmp`/`jcc` operands are
   wildcarded automatically. In the GUI: switch **Generate signature** to
   `Module RVA` (or `VA (absolute)`), enter `0x13BA0`, pick the instruction
   count and click **Generate**. Check the printed `Unique: yes` and quality
   line; if it says `no`, raise the instruction count or the signature size cap
   and generate again. **Copy** puts the pattern on the clipboard; **Export
   .sig** / **Export .json** save it to disk.

3. **Verify it against other builds/processes.** A good signature matches once
   in every version you care about and nowhere else:

   ```powershell
   siglab verify --pattern-file game_13BA0.sig --file old\game.exe --file new\game.exe --json verify.json
   ```

   Exit code `0` means every target reported `[OK]`; `2` means at least one was
   `[BROKEN]`, `[NOT UNIQUE]`, `[INCOMPLETE]` or errored. In the GUI: click
   **Add files...**, select `old\game.exe` and `new\game.exe`, paste or keep the
   pattern in the **AOB pattern** box and click **Run verify**. Rows show
   `UNIQUE`, `NOT UNIQUE`, `BROKEN`, `INCOMPLETE` or `ERROR: ...`; fix the
   signature by adding instructions/context or a manual `--mask` if a build is
   broken or not unique.

4. **Reuse the `.sig` later** with `scan --pattern-file game.sig --pid ...` or
   `verify --pattern-file game.sig ...`. For process scans, a `.sig` that
   records a module selects that module automatically when `--module` is
   omitted.

---

## Pattern syntax

IDA-style, whitespace-separated or compact, case-insensitive:

```text
48 8B 05 ?? ?? ?? ?? 48 85 C0     whitespace-separated bytes
488B05????????4885C0              compact even-length tokens
?  or  ??                         fully wildcarded byte
4?  or  ?F                        nibble masks (high or low nibble fixed)
```

- Whitespace (spaces, tabs, newlines) is ignored between tokens.
- A token is either a single `?` (one fully wildcarded byte) or an even number
  of nibbles; every pair of nibbles is one byte, so `4?`, `?F`, `??`, `488B05`
  are all valid tokens. A single hex digit such as `4` and tokens with an odd
  number of characters are rejected.
- Nibble tokens such as `4?` / `?F` are matched per nibble.
- Garbage is rejected with the 0-based character position (and token number) of
  the offending character.
- A pattern may contain at most 4096 bytes (the limit applies to `?` wildcard
  tokens as well as to hex/nibble tokens).
- `--pattern-file` accepts a plain text pattern file or a `SigLabSig v1` `.sig`
  file (detected by the `SigLabSig` header). Files are read as UTF-8; UTF-16LE
  with BOM is accepted. Input must be valid UTF-8 (or valid UTF-16LE with even
  length and valid surrogate pairs); invalid text is rejected with an error.

---

## CLI reference

### `siglab procs [--filter TEXT] [--json PATH]`

Lists processes via `CreateToolhelp32Snapshot` (`PID`, architecture, name, path).
Architecture and path come from query-only access
(`OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)`, `IsWow64Process2`,
`QueryFullProcessImageNameW`). `--filter` is a case-insensitive substring match
on PID, name or path.

### `siglab modules --pid PID [--json PATH]`

Lists modules via `EnumProcessModulesEx(..., LIST_MODULES_ALL)` +
`GetModuleInformation` / `GetModuleBaseNameW` / `GetModuleFileNameExW`:
module name, base address, size, path.

### `siglab regions --pid PID [--readable-only] [--json PATH]`

Walks the target address space with `VirtualQueryEx` and prints base, size,
state, protection and type. `--readable-only` keeps committed regions with
readable protection (`PAGE_READONLY`, `PAGE_READWRITE`, `PAGE_EXECUTE_READ`,
`PAGE_EXECUTE_READWRITE`, `PAGE_WRITECOPY`, `PAGE_EXECUTE_WRITECOPY`) and excludes
`PAGE_NOACCESS` and `PAGE_GUARD`.

### `siglab scan`

```text
scan --pattern "..."      [target] [--max-results N] [--json PATH]
scan --pattern-file PATH  [target] [--max-results N] [--json PATH]
```

Target (exactly one kind):

- `--pid PID --module NAME` — scan one module (base name, path, or unique
  substring match).
- `--pid PID --all-modules` — scan every module of the process (default with `--pid`).
- `--pid PID --all-regions` — scan all readable committed regions.
- `--file PATH` — scan a file on disk.

If `--pattern-file` points to a `.sig` that records a module and only `--pid` is
given, that module is scanned automatically; otherwise all modules are scanned.

Results include the absolute address, module and RVA (`address - module_base`),
module size, and file offset when scanning a file. `unique` is true when exactly
one match was found in the requested scope. `--max-results N` (default 100)
bounds stored matches; the report still records the true total and marks
`truncated` when not all matches are stored. A scan that finishes with zero
matches is still exit code `0`; check the output or JSON.

### `siglab gen`

```text
gen --pid PID (--address VA | --module NAME --rva RVA) [options]
```

Required:

- `--pid PID` — target process, opened read-only.
- `--address VA` — absolute target address.
- `--module NAME --rva RVA` — resolve target as module base + RVA (also fixes
  the uniqueness scope to that module).

Options:

| Option | Meaning |
| --- | --- |
| `--instructions N` | Initial instruction count (default 8). |
| `--max-bytes N` | Signature size cap, 1..128 (default 64). |
| `--context N` | Fixed raw bytes captured before the target address (counted inside `--max-bytes`, default 0). |
| `--wildcard-abs` | Also wildcard 4/8-byte immediate/`moffs` fields whose value looks like an absolute address (`moffs` always; immediates only when the value is pointer-like). Off by default. |
| `--mask "OFFSET:BYTES"` | Manual mask overlay, repeatable, e.g. `"8:?? ???? ??"`. `OFFSET` is a decimal or `0x`-prefixed byte offset of the first pattern byte inside the finished signature; fixed mask bytes must agree with the real target bytes. |
| `--all-regions` | Force the uniqueness scope to all readable regions (not allowed with `--module`). |
| `--verify` | Run an explicit final verification scan after the signature is built. |
| `--name TEXT` | Signature name used in JSON/`.sig`. |
| `--comment TEXT` | Comment stored in `.sig`. |
| `--json PATH` | Write JSON report. |
| `--sig PATH` | Write a `SigLabSig v1` `.sig` file. |

Without `--module` (and without `--all-regions`), uniqueness is checked in the
module that contains the address; if the address is not inside any module, all
readable regions are scanned. `--all-regions` forces all readable regions even
when the address is inside a module. Expansion continues decoding further
instructions beyond the initial `--instructions` count until the pattern is
unique or `--max-bytes` is reached; if the next instruction cannot be decoded,
expansion stops and reports a warning. There is no raw-byte fallback. If
uniqueness is not reached the tool says so honestly (`unique=false`, list of
matches, recommendation to expand the signature).

Exit code is `0` when a signature was produced (inspect `unique`), `2` on errors.

#### Generated signature rules

- The x64 length decoder walks instructions starting at the target address.
- `RIP`-relative displacements (ModRM `mod=00 r/m=101` and SIB `base=101`) are
  wildcarded (`??`).
- Relative branches/calls `E8`, `E9`, `EB`, `70-7F`, `0F 8x` have their
  `rel32`/`rel8` bytes wildcarded.
- With `--wildcard-abs`, `moffs` fields are always wildcarded; 4/8-byte
  immediates are wildcarded only when their value looks like an absolute
  pointer (32-bit: `0x10000..0x7FFFFFFF`; 64-bit: canonical address at least
  `0x10000`), so small constants stay fixed.
- Unknown, reserved or unsupported opcodes fail with an explicit
  `cannot decode at address` error instead of emitting garbage.

#### Quality score

`score` (0..100) and `quality` are heuristic:

- `+45` if the signature is unique;
- `+min(25, fixed_bytes)` and `+min(15, structural_fixed_bytes)` (fixed opcode /
  ModRM bytes tracked during decoding);
- `+10` when there are no wildcard bytes, otherwise `-min(30, wildcard_bytes * 3)`;
- `+min(5, (nibble_wildcard_bytes + 1) / 2)` for nibble masks;
- `+5` when no absolute-looking fixed fields remain, otherwise
  `-min(15, abs_fixed_bytes * 2)`;
- the total is clamped to 0..100; a non-unique signature gets quality
  `not_unique` and its score is capped at 40 regardless of the raw total;
- quality bands for unique signatures: `excellent` >= 85, `good` >= 70,
  `fair` >= 50, otherwise `weak`.

### `siglab verify`

```text
verify (--file PATH | --pid PID)... [--module NAME] [--max-results N] [--json PATH]
       (--pattern TEXT | --pattern-file PATH)
```

`--file` and `--pid` are repeatable. `--module` applies to every `--pid` target;
without it, all readable regions of each process are scanned. Prints the match
count, status and addresses for each target:

- `[OK]` — exactly one match in a fully scanned target.
- `[BROKEN]` — zero matches in a fully scanned target.
- `[BROKEN/INCOMPLETE]` / `[INCOMPLETE]` — scan could not cover everything
  (for example a region could not be read); warnings are listed.
- `[NOT UNIQUE]` — more than one match.
- `[CANCELLED]` — scan was cancelled.
- `[ERROR]` — target could not be opened/scanned.

Exit code `0` only when every target is `[OK]`; otherwise `2`. `[ERROR]` lines
and their warnings are written to stderr.

---

## JSON report

`--json PATH` writes a single UTF-8 JSON document. The top-level keys:

```json
{
  "tool": "SigLab",
  "version": "1.0.0",
  "target": { "type": "module", "description": "...", "pid": 1234,
              "module": "pwsh.EXE", "module_base": "0x7FF7AEB90000",
              "module_size": 311296 },
  "pattern": "48 83 EC 28 E8 ?? ?? ?? ?? 48 83 C4 28 E9 ?? ?? ?? ??",
  "unique": true,
  "total_matches": 1,
  "truncated": false,
  "complete": true,
  "matches": [
    { "address": "0x7FF7AEBA3BA0", "module": "pwsh.EXE", "rva": "0x13BA0",
      "module_size": 311296 }
  ],
  "signature": {
    "name": "pwsh.EXE+0x13BA0",
    "pattern": "48 83 EC 28 E8 ?? ?? ?? ?? 48 83 C4 28 E9 ?? ?? ?? ??",
    "bytes": 18, "wildcards": 8, "fixed_bytes": 10, "nibble_wildcards": 0,
    "instructions": 4,
    "module": "pwsh.EXE", "module_base": "0x7FF7AEB90000", "module_size": 311296,
    "rva": "0x13BA0", "address": "0x7FF7AEBA3BA0",
    "target_address": "0x7FF7AEBA3BA0", "target_rva": "0x13BA0",
    "unique": true, "complete": true, "matches": 1,
    "quality": "weak", "score": 44, "verified": false,
    "expansion_bytes": [18]
  },
  "warnings": []
}
```

Depending on the command, reports also carry `results` (verify), `modules`,
`regions` or `processes`. Addresses/RVAs are uppercase `0x` strings, counts are
numbers. Top-level and per-target `truncated` are true when not all matches are
stored (`--max-results`). For `verify`, each `results` entry contains `ok`,
`status` (`ok`, `broken`, `not_unique`, `incomplete`, `broken_incomplete`,
`cancelled`, `error`), `unique`, `complete`, `truncated`, `error`, `matches`
and `warnings`. `ok` is true only when `status` is `ok` (the same condition as
console `[OK]`: exactly one match in a fully scanned target), and a target that
failed with an error has `ok=false` and `complete=false`. For `gen`, `--verify`
adds a final verification scan and sets `signature.verified` accordingly.
Strings are emitted as valid UTF-8; stray invalid bytes are replaced with
`\ufffd`.

---

## `SigLabSig v1` (`.sig`) format

`.sig` is a small human-readable text format owned by SigLab. It is **not** the
binary IDA `.sig` format and cannot be loaded by IDA.

```text
SigLabSig v1
name=pwsh.EXE+0x13BA0
module=pwsh.EXE
rva=0x13BA0
pattern=48 83 EC 28 E8 ?? ?? ?? ?? 48 83 C4 28 E9 ?? ?? ?? ??
comment=
```

- First non-empty line must be exactly `SigLabSig v1` (no surrounding
  whitespace); empty lines are ignored.
- Following lines are `key=value` with keys `name`, `module`, `rva`, `pattern`,
  `comment`. Unknown keys, duplicate keys or a missing `pattern` are errors.
- `pattern` is required, validated by the AOB parser (wildcards and nibble masks
  are kept) and stored in canonical space-separated form. A bad pattern error
  reports the line number.
- `rva` accepts decimal or `0x`-prefixed hex.
- A line starting with `#` is a free-form comment.
- Values support `\\`, `\n`, `\r` escapes; surrounding whitespace is trimmed.
- A UTF-8 BOM is tolerated. Files must be valid UTF-8 or valid UTF-16LE with
  BOM (even byte length, valid surrogate pairs); invalid text is rejected.
- `module`/`rva` are empty/`0` for signatures that do not belong to a module.

Load a `.sig` in `scan` or `verify` with `--pattern-file out.sig`; when `scan`
gets `--pid` and the `.sig` names a module, that module is selected
automatically.

---

## GUI (`siglab-gui.exe`)

Native Win32 + GDI window, per-monitor DPI-aware (`DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2`),
double-buffered (`WM_PAINT` paints into a memory bitmap, then `BitBlt`), with
standard child controls (ListViews, edits, combo boxes, buttons, progress bar).
No `.rc` resources, no external assets; fonts are Segoe UI and Consolas created
at runtime.

Layout:

- **Processes** — refresh button, filter/PID edit (matches PID, name or path
  as you type; the selected process and its modules are kept even if the filter
  hides it), list with PID / Arch / Name.
- **Modules of selected process** — Module / Base / Size list; selecting a row
  sets the module used by Scan (selected-module scope) and Generate (Module RVA
  mode).
- **AOB pattern & scan results** — pattern edit, scope selector
  (`Selected module` or `All readable regions`), **Search**, **Cancel**, and a
  results list with Address / Module / RVA / Unique.
- **Generate signature** — Address/RVA (hex) edit, mode selector
  (`VA (absolute)` or `Module RVA`), instruction count (1..512, default 8),
  **Generate**, read-only signature display (pattern, module+RVA, address, size,
  wildcards, uniqueness, quality/score, warnings), **Copy** (pattern to
  clipboard), **Export .sig**, **Export .json** (via `GetSaveFileNameW`), and
  `Wildcard abs` checkbox.
- **Verify pattern in files** — **Add files...** (multi-select `GetOpenFileNameW`),
  **Run verify** (uses the pattern currently in the pattern edit, or paste a
  generated signature there), **Clear**, results list with File / Matches /
  Status (`UNIQUE`, `NOT UNIQUE`, `BROKEN`, `INCOMPLETE`, `BROKEN/INCOMPLETE`,
  `CANCELLED`, `ERROR: ...`).
- **Status bar** — last operation summary; **progress bar** in the header while
  a job runs.

Long operations (scan, generate, verify) run on a worker thread. Progress is
posted to the UI thread via `WM_APP_PROGRESS`; completion via `WM_APP_JOB_DONE`
(with a timer polling the job's done flag as a fallback). Action buttons are
disabled while a job runs and **Cancel** sets the job's cooperative cancel flag.
Closing the window requests cancellation and closes as soon as the worker stops,
without blocking the UI message loop. Tab/Shift+Tab move focus between controls,
and the process filter matches PID, name or path (Unicode case-insensitive).

Scan/generate limits in the GUI are fixed for safety: `max_results = 200`,
`max_bytes = 64`, `instructions` 1..512, `context = 0`. The GUI never writes to
the target process.

---

## x64 length decoder coverage and limits

`x64_length` is a table-driven instruction-length decoder, not a disassembler.
It handles:

- Legacy prefixes (`LOCK`, `REP`/`REPNE`, segment overrides, `66`, `67`), REX
  `40-4F`. VEX/EVEX prefixes are rejected as unsupported rather than guessed.
- Opcode maps: one-byte, `0F`, and `0F 38` / `0F 3A` restricted to a table of
  known legacy opcodes (SSSE3/SSE4/AES/SHA/MOVBE/CRC32/ADCX/ADOX/INVEPT/
  INVVPID/INVPCID/ENQCMD*/MOVDIR*); reserved or unknown entries are rejected.
- ModRM / SIB / displacement / immediate lengths using opcode tables and
  group opcodes.
- RIP-relative and relative-branch classification feeding the wildcard logic.

It deliberately fails with `cannot decode at address` for unknown, reserved or
unsupported encodings. It does not decode operands semantically, does not
validate privileged instructions, and may reject rare/obscure encodings (for
example newer legacy-map additions not in the table). That is the intended
trade-off: never emit a signature from bytes it cannot account for.

---

## Limitations

- Read-only by design. SigLab cannot and will not write target memory, inject
  code, install hooks, load drivers, or bypass anti-cheat / protected-process
  restrictions. Protected processes (system processes, PPL, anti-cheat) simply
  return access denied / partial reads, reported as errors or warnings.
- `regions` and `--all-regions` depend on `VirtualQueryEx` / `ReadProcessMemory`
  permissions; unreadable regions are skipped with warnings and mark the scan
  incomplete.
- The length decoder covers a practical subset of x64; see above.
- x86 (WOW64) processes are listed but signature generation is designed for
  x64 code; scanning works on any readable bytes.
- File scanning is a flat byte scan of the file on disk; it does not parse PE
  sections, apply relocations, or translate RVAs — file offsets are shown as
  file offsets.
- The GUI intentionally keeps a small, fixed feature set (no signature editing,
  no module-level filter box, one job at a time).
- Patterns and the `.sig` format are SigLab-specific; `.sig` is not compatible
  with IDA's binary `.sig`.
- Locale-dependent console output: data lines use ASCII hex/English text; the
  Windows error text appended after `(Win32 error N)` may be localized by the OS.

---

## Security and safe use

- SigLab opens foreign processes with `PROCESS_VM_READ | PROCESS_QUERY_INFORMATION`
  only, and reads memory through `ReadProcessMemory`. Listing processes and
  modules uses query-only access. There is no `WriteProcessMemory`,
  `VirtualAllocEx` on targets, `CreateRemoteThread`, hooking, or driver.
- Use it only on processes you own or are authorized to analyze. Scanning
  processes you do not own may be restricted by their protection and by law or
  policy in your jurisdiction.
- Cancelling a scan stops the worker cooperatively; reading a huge region may
  take a moment to notice the cancel flag.
- Exported `.sig`/`.json` files contain module names, RVAs, addresses and
  pattern bytes from the scanned target; treat them as potentially sensitive.

---

## Verification notes

Built and tested in this repository with Visual Studio 2022 (MSVC 14.44.35207,
toolset v143), Windows SDK 10.0.26100.0, x64 Release:

- `cmake -S . -B build -A x64` and `cmake --build build --config Release`
  produce all four targets with `/W4` and no warnings.
- `siglab_tests.exe` passes all tests (see the summary line printed on each run).
- CLI smoke checks cover: file scan with nibble/byte wildcards and `--json`,
  `verify` over matching and changed files (exit `0` / `2`), live-process
  `modules` / `regions` / `scan --module` / `gen` / `verify --pattern-file` with
  a `.sig` exported by `gen`, and loading that `.sig` back into `scan`/`verify`.
- GUI was launched and exercised (selecting a live process and module, module
  and all-regions scan, cancel, generate, copy, verify over files, `.sig`/`.json`
  export) via window messages and visual inspection of window captures on this
  machine; see the project report for what was not covered.
- GitHub Actions (`.github/workflows/ci.yml`) runs the same configure/build/test
  and CLI smoke steps on `windows-latest` for every push and pull request, and
  attaches the zipped binaries to tagged releases (`v*`).

---

## License

MIT — see `LICENSE`.
