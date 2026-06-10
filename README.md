# PE Binary Dissector

Deep static analysis tool for Windows PE (Portable Executable) files. Analyzes headers, sections, imports, exports, resources, and detects packers with risk scoring.

## Quick Start

```bash
pip install pefile colorama
python pe_dissector.py malware.exe
```

That's it. No flags needed.

## Installation

```bash
# Clone or download the files, then:
pip install -r requirements.txt
```

**Requirements:** Python 3.8+ | `pefile` | `colorama`

## Usage

### Single file — just pass the path

```bash
python pe_dissector.py malware.exe
python pe_dissector.py C:\Windows\System32\notepad.exe
```

### Batch analysis — multiple files, directories, or globs

```bash
python pe_dissector.py file1.exe file2.exe file3.dll
python pe_dissector.py ./suspicious_folder/
python pe_dissector.py *.exe *.dll
python pe_dissector.exe samples\   # Windows drag-and-drop a folder
```

### Output options

| Flag | Description |
|---|---|
| `-o report.json` | Save JSON report to file |
| `-o -` | Print JSON to stdout (pipe to other tools) |
| `--csv summary.csv` | Export batch summary to CSV |
| `-q, --quiet` | Suppress per-file output, show batch summary only |
| `--no-color` | Plain text (no ANSI colors) |
| `--minimal` | JSON only, no terminal summary |

### Examples

```bash
# Full terminal report
python pe_dissector.py malware.exe

# Save JSON + terminal output
python pe_dissector.py malware.exe -o report.json

# Scan a directory, quiet batch summary
python pe_dissector.py ./samples/ -q

# Scan multiple files, export everything
python pe_dissector.py *.exe -o results.json --csv audit.csv

# Pipe JSON to another tool (jq, python, etc.)
python pe_dissector.py malware.exe -o - --minimal | python -m json.tool
```

## What It Analyzes

| Feature | Details |
|---|---|
| **Headers** | Machine (x86/x64/ARM), subsystem (GUI/Console/Driver), characteristics, linker version, OS version, Rich Header, compile timestamp |
| **Sections** | Name, virtual address, raw/virtual size, permissions, characteristics, **Shannon entropy** with visual bar |
| **Imports** | All imported DLLs and functions, **70+ suspicious API signatures** flagged (injection, keylog, anti-debug, network, etc.) |
| **Exports** | Function names, ordinals, forwarder strings |
| **Resources** | Type identification (MANIFEST, VERSION, ICON, BITMAP, etc.), sizes, counts |
| **Packer Detection** | 30+ known packer section signatures (UPX, MPRESS, ASPack, VMProtect, Themida, etc.) + entropy-based heuristic |
| **Security** | Digital signature, TLS callbacks, debug directory, load config, ASLR/DEP/CFG flags |
| **Hashing** | MD5, SHA1, SHA256 |
| **Risk Scoring** | 0–100 score with detailed factor breakdown |

## Risk Score Factors

| Factor | Points |
|---|---|
| Suspicious imports | +10 each (max +50) |
| High-entropy sections (>7.2) | +20 each (max +40) |
| Known packer detected | +30 |
| No exports + high entropy | +15 |
| Future/anomalous timestamp | +10 to +25 |
| TLS callbacks | +15 |
| Suspicious section names | +10 |
| Section anomalies | +10 |
| Overall high file entropy | +15 |
| Unsigned executable | +5 |

## Output

**Terminal:** Color-coded summary with entropy bars, flagged items in red, risk score prominently displayed.

**JSON:** Complete structured report with all findings — suitable for automated processing, integration with other tools, or feeding into a database.

## Files

```
pe_dissector.py       Main tool (single file, zero dependencies beyond pip packages)
requirements.txt      pip dependencies
README.md             This file
```

## License

MIT
