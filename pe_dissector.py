#!/usr/bin/env python3
"""
PE Binary Dissector — Deep Static Analysis of Windows PE Files

Features:
  • Full PE header parsing (machine, subsystem, characteristics, versions)
  • Section analysis with Shannon entropy calculation
  • Import/Export enumeration with suspicious API flagging
  • Resource tree analysis with type identification
  • Packer detection via section signatures + entropy heuristics
  • TLS callback, debug directory, digital signature checks
  • MD5/SHA1/SHA256 hashing
  • Risk scoring (0-100) with detailed factor breakdown
  • Color-coded terminal summary
  • JSON audit report output

Usage:
  pe_dissector.py --file malware.exe --output report.json
  pe_dissector.py --file malware.exe
  pe_dissector.py --file malware.exe --output - --no-color
"""

import argparse
import json
import math
import hashlib
import os
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

try:
    import pefile
except ImportError:
    sys.exit("[-] pefile is required. Install with: python -m pip install pefile")

try:
    from colorama import init, Fore, Back, Style
    init(autoreset=True)
except ImportError:
    class _Dummy:
        def __getattr__(self, _):
            return ""
    Fore = Back = Style = _Dummy()


class _NoColor:
    def __getattr__(self, _):
        return ""
    def __bool__(self):
        return False


# ─── Constants ───────────────────────────────────────────────────────────────

MACHINE_TYPES = {
    0x014c: "x86 (I386)",
    0x8664: "x64 (AMD64)",
    0x01c4: "ARMv7 (Thumb-2)",
    0xaa64: "ARM64 (AARCH64)",
    0x01c0: "ARM (Little Endian)",
    0x01c2: "ARM (Thumb)",
    0x0200: "Itanium (IA64)",
    0x5032: "RISC-V 32-bit",
    0x5064: "RISC-V 64-bit",
    0x5128: "RISC-V 128-bit",
    0x01d3: "MIPS16",
    0x01f1: "MIPS FPU",
    0x01f2: "MIPS FPU16",
    0x0266: "MIPS (MIPS32)",
    0x0284: "Alpha AXP",
    0x02d0: "PowerPC (Little Endian)",
    0x0EBC: "EFI Byte Code",
    0x0166: "M32R",
}

SUBSYSTEMS = {
    0: "Unknown",
    1: "Native (Driver)",
    2: "Windows GUI",
    3: "Windows Console",
    5: "OS/2 Console",
    7: "POSIX Console",
    8: "Native (Windows 9x)",
    9: "Windows CE GUI",
    10: "EFI Application",
    11: "EFI Boot Service Driver",
    12: "EFI Runtime Driver",
    13: "EFI ROM",
    14: "XBOX",
    15: "Windows Boot Application",
    16: "XBOX 360",
}

CHARACTERISTICS_FLAGS = [
    (0x0001, "IMAGE_FILE_RELOCS_STRIPPED", "Relocation stripped"),
    (0x0002, "IMAGE_FILE_EXECUTABLE_IMAGE", "Executable image"),
    (0x0004, "IMAGE_FILE_LINE_NUMS_STRIPPED", "Line numbers stripped"),
    (0x0008, "IMAGE_FILE_LOCAL_SYMS_STRIPPED", "Local symbols stripped"),
    (0x0010, "IMAGE_FILE_AGGRESSIVE_WS_TRIM", "Working set trim"),
    (0x0020, "IMAGE_FILE_LARGE_ADDRESS_AWARE", "Large address aware (>2GB)"),
    (0x0040, "IMAGE_FILE_RESERVED", "Reserved"),
    (0x0080, "IMAGE_FILE_BYTES_REVERSED_LO", "Bytes reversed (lo)"),
    (0x0100, "IMAGE_FILE_32BIT_MACHINE", "32-bit machine"),
    (0x0200, "IMAGE_FILE_DEBUG_STRIPPED", "Debug info stripped"),
    (0x0400, "IMAGE_FILE_REMOVABLE_RUN_FROM_SWAP", "Run from swap on removable"),
    (0x0800, "IMAGE_FILE_NET_RUN_FROM_SWAP", "Run from swap on network"),
    (0x1000, "IMAGE_FILE_SYSTEM", "System file"),
    (0x2000, "IMAGE_FILE_DLL", "DLL"),
    (0x4000, "IMAGE_FILE_UP_SYSTEM_ONLY", "Uniprocessor only"),
    (0x8000, "IMAGE_FILE_BYTES_REVERSED_HI", "Bytes reversed (hi)"),
]

DLL_CHARACTERISTICS_FLAGS = [
    (0x0020, "IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA", "High-entropy 64-bit ASLR"),
    (0x0040, "IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE", "ASLR compatible"),
    (0x0080, "IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY", "Code integrity enforced"),
    (0x0100, "IMAGE_DLLCHARACTERISTICS_NX_COMPAT", "DEP / NX compatible"),
    (0x0200, "IMAGE_DLLCHARACTERISTICS_NO_ISOLATION", "No isolation"),
    (0x0400, "IMAGE_DLLCHARACTERISTICS_NO_SEH", "No SEH"),
    (0x0800, "IMAGE_DLLCHARACTERISTICS_NO_BIND", "Do not bind"),
    (0x1000, "IMAGE_DLLCHARACTERISTICS_APPCONTAINER", "AppContainer"),
    (0x2000, "IMAGE_DLLCHARACTERISTICS_WDM_DRIVER", "WDM Driver"),
    (0x4000, "IMAGE_DLLCHARACTERISTICS_GUARD_CF", "Control Flow Guard"),
    (0x8000, "IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE", "Terminal Server aware"),
]

SECTION_CHAR_FLAGS = [
    (0x00000020, "CODE", "Contains executable code"),
    (0x00000040, "INIT_DATA", "Contains initialized data"),
    (0x00000080, "UNINIT_DATA", "Contains uninitialized data"),
    (0x02000000, "DISCARDABLE", "Can be discarded"),
    (0x04000000, "NOT_CACHED", "Cannot be cached"),
    (0x08000000, "NOT_PAGED", "Cannot be paged"),
    (0x10000000, "SHARED", "Shared memory"),
    (0x20000000, "EXECUTE", "Executable"),
    (0x40000000, "READ", "Readable"),
    (0x80000000, "WRITE", "Writable"),
]

RESOURCE_TYPE_NAMES = {
    1: "CURSOR",
    2: "BITMAP",
    3: "ICON",
    4: "MENU",
    5: "DIALOG",
    6: "STRING",
    7: "FONTDIR",
    8: "FONT",
    9: "ACCELERATOR",
    10: "RCDATA",
    11: "MESSAGETABLE",
    12: "GROUP_CURSOR",
    14: "GROUP_ICON",
    16: "VERSION",
    17: "DLGINCLUDE",
    19: "PLUGPLAY",
    20: "VXD",
    21: "ANICURSOR",
    22: "ANIICON",
    23: "HTML",
    24: "MANIFEST",
}

PACKER_SIGNATURES = {
    ".UPX0": ("UPX", 3),
    ".UPX1": ("UPX", 3),
    ".UPX2": ("UPX", 3),
    ".MPRESS1": ("MPRESS", 3),
    ".MPRESS2": ("MPRESS", 3),
    ".aspack": ("ASPack", 3),
    ".adata": ("ASPack", 3),
    ".tsuarch": ("TSUArch", 2),
    ".petite": ("Petite", 3),
    ".sydata": ("Simple Pack", 2),
    ".enigma1": ("Enigma Protector", 3),
    ".enigma2": ("Enigma Protector", 3),
    ".be0": ("BeRoEXEPacker", 2),
    ".be1": ("BeRoEXEPacker", 2),
    ".rlpack": ("RLPack", 2),
    ".nsp0": ("NsPack", 2),
    ".nsp1": ("NsPack", 2),
    ".nsp2": ("NsPack", 2),
    ".packed": ("General Packed", 1),
    ".winapi": ("WinAPI Packer", 1),
    ".wwpck": ("WWPacker", 2),
    ".y0": ("Y0da Protector", 3),
    ".y1": ("Y0da Protector", 3),
    ".mackt": ("MackT LSX", 2),
    ".sforce": ("StarForce", 2),
    ".shatt": ("Shattered", 2),
    ".foxy": ("FoxProtect", 2),
    ".mask": ("MaskPE", 2),
    ".ecrypt": ("eCrypt", 2),
    ".themida": ("Themida", 3),
    ".vmp0": ("VMProtect", 3),
    ".vmp1": ("VMProtect", 3),
    ".vmp2": ("VMProtect", 3),
}

SUSPICIOUS_IMPORTS = {
    # Process manipulation / injection
    "CreateRemoteThread": "Remote thread injection",
    "VirtualAllocEx": "Remote memory allocation",
    "WriteProcessMemory": "Remote memory write",
    "ReadProcessMemory": "Remote memory read",
    "VirtualProtectEx": "Remote memory protection",
    "NtUnmapViewOfSection": "Process hollowing",
    "NtCreateThreadEx": "Native thread creation",
    "QueueUserAPC": "APC injection vector",
    "SetWindowsHookExA": "Windows hook installation",
    "SetWindowsHookExW": "Windows hook installation",
    "SetWinEventHook": "Event hook (keylog vector)",

    # Dynamic API resolution
    "LoadLibraryA": "Dynamic DLL loading",
    "LoadLibraryW": "Dynamic DLL loading",
    "LoadLibraryExA": "Dynamic DLL loading",
    "LoadLibraryExW": "Dynamic DLL loading",
    "GetProcAddress": "Dynamic API resolution",
    "LdrLoadDll": "Native DLL loading",
    "LdrGetDllHandle": "Native DLL resolution",
    "LdrGetProcedureAddress": "Native API resolution",

    # Command execution
    "WinExec": "Command execution",
    "ShellExecuteA": "Shell execution",
    "ShellExecuteW": "Shell execution",
    "ShellExecuteExA": "Shell execution",
    "ShellExecuteExW": "Shell execution",
    "CreateProcessA": "Process creation",
    "CreateProcessW": "Process creation",
    "CreateProcessAsUserA": "Process creation as user",
    "CreateProcessAsUserW": "Process creation as user",
    "CreateProcessWithLogonW": "Process with credentials",
    "system": "Command execution (CRT)",
    "_wsystem": "Command execution (CRT)",
    "popen": "Command execution (CRT)",

    # Network
    "URLDownloadToFileA": "URL to file download",
    "URLDownloadToFileW": "URL to file download",
    "InternetOpenA": "Internet session open",
    "InternetOpenW": "Internet session open",
    "InternetConnectA": "Internet connection",
    "InternetConnectW": "Internet connection",
    "InternetOpenUrlA": "URL access",
    "InternetOpenUrlW": "URL access",
    "HttpSendRequestA": "HTTP request send",
    "HttpSendRequestW": "HTTP request send",
    "WSAStartup": "Winsock init",
    "socket": "Socket creation",
    "connect": "Socket connect",
    "send": "Socket send",
    "recv": "Socket receive",
    "WSASocketA": "Winsock socket",
    "WSASocketW": "Winsock socket",
    "WSAConnect": "Winsock connect",
    "WSASend": "Winsock send",
    "WSARecv": "Winsock receive",

    # Registry
    "RegCreateKeyExA": "Registry key creation",
    "RegCreateKeyExW": "Registry key creation",
    "RegSetValueExA": "Registry value write",
    "RegSetValueExW": "Registry value write",
    "RegOpenKeyExA": "Registry key open",
    "RegOpenKeyExW": "Registry key open",

    # Service manipulation
    "CreateServiceA": "Service creation",
    "CreateServiceW": "Service creation",
    "StartServiceA": "Service start",
    "StartServiceW": "Service start",
    "OpenSCManagerA": "SCM access",
    "OpenSCManagerW": "SCM access",
    "ControlService": "Service control",

    # Privilege / token
    "AdjustTokenPrivileges": "Privilege adjustment",
    "LookupPrivilegeValueA": "Privilege lookup",
    "LookupPrivilegeValueW": "Privilege lookup",
    "OpenProcessToken": "Token open",
    "OpenThreadToken": "Token open",
    "ImpersonateLoggedOnUser": "User impersonation",
    "RevertToSelf": "Privilege revert",
    "SeShutdownPrivilege": "Shutdown privilege",
    "SetPrivilege": "Privilege setting",

    # Keylogging / monitoring
    "GetAsyncKeyState": "Key state poll (keylog)",
    "GetForegroundWindow": "Window focus detection",
    "GetWindowTextA": "Window text capture",
    "GetWindowTextW": "Window text capture",
    "GetClipboardData": "Clipboard read",
    "SetClipboardData": "Clipboard write",
    "RegisterHotKey": "Hotkey registration",
    "SetWindowsHookA": "Hook installation",
    "SetWindowsHookW": "Hook installation",

    # Credential theft / dumping
    "MiniDumpWriteDump": "Process memory dump",
    "MiniDumpReadDumpStream": "Process dump read",
    "WriteDump": "Memory dump output",
    "CryptUnprotectData": "Data decryption (credential theft)",

    # Anti-debug / evasion
    "IsDebuggerPresent": "Anti-debug check",
    "CheckRemoteDebuggerPresent": "Anti-debug check",
    "NtQueryInformationProcess": "Process info query",
    "NtSetInformationThread": "Thread hiding (anti-debug)",
    "NtQuerySystemInformation": "System info query",
    "OutputDebugStringA": "Anti-debug output",
    "OutputDebugStringW": "Anti-debug output",
    "VirtualProtect": "Memory protection change",

    # File operations (potential dropper)
    "WriteFile": "File write (dropper)",
    "CreateFileA": "File creation",
    "CreateFileW": "File creation",
    "DeleteFileA": "File deletion",
    "DeleteFileW": "File deletion",
    "MoveFileA": "File move",
    "MoveFileW": "File move",
    "CopyFileA": "File copy",
    "CopyFileW": "File copy",

    # WMI / COM
    "CoInitializeEx": "COM initialization",
    "CoCreateInstance": "COM object creation",
    "IWebBrowser2": "Browser COM control",
    "ExecQuery": "WMI query",
}

STANDARD_SECTIONS = {
    ".text", ".data", ".rdata", ".idata", ".edata", ".pdata", ".xdata",
    ".reloc", ".rsrc", ".tls", ".debug", ".bss", ".cormeta", ".sxdata",
    ".gfids", ".00cfg", ".ndata", ".didat", ".wpo", ".buildid",
    ".mrdata", ".rtc", ".gfids", ".sdata", ".sbss", ".lit4", ".lit8",
    ".CRT", ".tls$", ".loadcfg", ".chks64",
}

MALICIOUS_SECTION_KEYWORDS = [
    "packed", "crypt", "encrypt", "stolen", "inject", "shell", "pe2pe",
    "hook", "hide", "protect", "vmprotect", "enigma", "themida", "obsidium",
    "armadillo", "starforce", "safedisc", "securom",
]


# ─── Utility Functions ──────────────────────────────────────────────────────

def fmt_size(size: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.2f} TB"


def decode_str(s) -> str:
    if s is None:
        return "N/A"
    if isinstance(s, bytes):
        return s.decode("utf-8", errors="replace").strip("\x00")
    return str(s).strip("\x00")


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    length = len(data)
    freq = Counter(data)
    ent = 0.0
    for count in freq.values():
        p = count / length
        ent -= p * math.log2(p)
    return round(ent, 4)


def entropy_bar(ent: float, width: int = 10) -> str:
    filled = max(0, min(width, int((ent / 8.0) * width)))
    bar = "#" * filled + "." * (width - filled)
    return bar


def file_hashes(path: str) -> dict:
    sha256 = hashlib.sha256()
    sha1 = hashlib.sha1()
    md5 = hashlib.md5()
    with open(path, "rb") as f:
        while True:
            buf = f.read(65536)
            if not buf:
                break
            sha256.update(buf)
            sha1.update(buf)
            md5.update(buf)
    return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}


def ts_to_str(ts: int) -> str:
    try:
        dt = datetime.fromtimestamp(ts, tz=timezone.utc)
        return dt.strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OSError, OverflowError, ValueError):
        return f"Invalid ({ts})"


# ─── Main Analysis Engine ───────────────────────────────────────────────────

def analyze_pe(path: str) -> dict:
    pe = pefile.PE(path, fast_load=True)
    pe.full_load()  # load all directories

    file_size = os.path.getsize(path)
    info = {"filename": os.path.basename(path), "file_size": file_size, "file_size_human": fmt_size(file_size)}
    report = {"file_info": info, "hashes": file_hashes(path)}

    # ── DOS Header ────────────────────────────────────────────────────────
    report["dos_header"] = {
        "e_magic": hex(pe.DOS_HEADER.e_magic),
        "e_lfanew": hex(pe.DOS_HEADER.e_lfanew),
    }

    # ── NT Header / File Header ──────────────────────────────────────────
    fh = pe.FILE_HEADER
    # Detect Rich Header
    rich_hdr_raw = None
    try:
        rich_hdr_raw = pe.parse_rich_header()
    except Exception:
        pass

    chars_decoded = []
    for mask, name, desc in CHARACTERISTICS_FLAGS:
        if fh.Characteristics & mask:
            chars_decoded.append({"name": name, "description": desc})

    report["file_header"] = {
        "machine": MACHINE_TYPES.get(fh.Machine, f"Unknown (0x{fh.Machine:04x})"),
        "machine_raw": f"0x{fh.Machine:04x}",
        "number_of_sections": fh.NumberOfSections,
        "timestamp": ts_to_str(fh.TimeDateStamp),
        "timestamp_raw": fh.TimeDateStamp,
        "pointer_to_symbol_table": fh.PointerToSymbolTable,
        "number_of_symbols": fh.NumberOfSymbols,
        "size_of_optional_header": fh.SizeOfOptionalHeader,
        "characteristics_raw": f"0x{fh.Characteristics:04x}",
        "characteristics": chars_decoded,
        "rich_header": {
            "present": rich_hdr_raw is not None,
            "summary": str(rich_hdr_raw) if rich_hdr_raw else None,
        },
    }

    # ── Optional Header ──────────────────────────────────────────────────
    oh = pe.OPTIONAL_HEADER
    is_pe32plus = pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS

    dll_chars = []
    if hasattr(oh, "DllCharacteristics"):
        for mask, name, desc in DLL_CHARACTERISTICS_FLAGS:
            if oh.DllCharacteristics & mask:
                dll_chars.append({"name": name, "description": desc})

    subsys_name = SUBSYSTEMS.get(oh.Subsystem, f"Unknown (0x{oh.Subsystem:02x})")

    oh_data = {
        "magic": "PE32+" if is_pe32plus else "PE32",
        "linker_version": f"{oh.MajorLinkerVersion}.{oh.MinorLinkerVersion}",
        "size_of_code": f"0x{oh.SizeOfCode:X}",
        "size_of_initialized_data": f"0x{oh.SizeOfInitializedData:X}",
        "size_of_uninitialized_data": f"0x{oh.SizeOfUninitializedData:X}",
        "entry_point": f"0x{oh.AddressOfEntryPoint:X}",
        "entry_point_rva": oh.AddressOfEntryPoint,
        "base_of_code": f"0x{oh.BaseOfCode:X}",
        "image_base": f"0x{oh.ImageBase:X}",
        "section_alignment": f"0x{oh.SectionAlignment:X}",
        "section_alignment_val": oh.SectionAlignment,
        "file_alignment": f"0x{oh.FileAlignment:X}",
        "file_alignment_val": oh.FileAlignment,
        "os_version": f"{oh.MajorOperatingSystemVersion}.{oh.MinorOperatingSystemVersion}",
        "image_version": f"{oh.MajorImageVersion}.{oh.MinorImageVersion}",
        "subsystem_version": f"{oh.MajorSubsystemVersion}.{oh.MinorSubsystemVersion}",
        "subsystem": subsys_name,
        "subsystem_raw": oh.Subsystem,
        "dll_characteristics": dll_chars,
        "size_of_heap_reserve": f"{oh.SizeOfHeapReserve:X}",
        "size_of_heap_commit": f"{oh.SizeOfHeapCommit:X}",
        "size_of_stack_reserve": f"{oh.SizeOfStackReserve:X}",
        "size_of_stack_commit": f"{oh.SizeOfStackCommit:X}",
        "number_of_rva_and_sizes": oh.NumberOfRvaAndSizes,
    }
    report["optional_header"] = oh_data

    # ── Sections ──────────────────────────────────────────────────────────
    sections_out = []
    for sec in pe.sections:
        raw_data = sec.get_data() if hasattr(sec, "get_data") else b""
        ent = entropy(raw_data)
        name = decode_str(sec.Name)

        sec_chars = []
        perms = []
        for mask, flag, desc in SECTION_CHAR_FLAGS:
            if sec.Characteristics & mask:
                sec_chars.append({"flag": flag, "description": desc})
                if flag == "EXECUTE":
                    perms.append("X")
                elif flag == "READ":
                    perms.append("R")
                elif flag == "WRITE":
                    perms.append("W")

        sections_out.append({
            "name": name,
            "virtual_address": f"0x{sec.VirtualAddress:X}",
            "virtual_size": f"0x{sec.Misc_VirtualSize:X}",
            "virtual_size_bytes": sec.Misc_VirtualSize,
            "raw_size": f"0x{sec.SizeOfRawData:X}",
            "raw_size_bytes": sec.SizeOfRawData,
            "pointer_to_raw": f"0x{sec.PointerToRawData:X}",
            "number_of_relocations": sec.NumberOfRelocations,
            "characteristics_raw": f"0x{sec.Characteristics:08x}",
            "characteristics": sec_chars,
            "permissions": "/".join(perms) if perms else "---",
            "entropy": ent,
            "is_packed_section": ent > 7.2,
        })

    report["sections"] = sections_out

    # Overall file entropy (read raw bytes)
    with open(path, "rb") as f:
        raw_bytes = f.read()
    report["overall_entropy"] = entropy(raw_bytes)

    # ── Imports ───────────────────────────────────────────────────────────
    imports_out = []
    suspicious_imports = []
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT") and pe.DIRECTORY_ENTRY_IMPORT:
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = decode_str(entry.dll)
            funcs = []
            if hasattr(entry, "imports"):
                for imp in entry.imports:
                    name = decode_str(imp.name) if imp.name else f"ord_{imp.ordinal}" if imp.ordinal else "ord_N/A"
                    sus = name in SUSPICIOUS_IMPORTS
                    reason = SUSPICIOUS_IMPORTS.get(name) if sus else None
                    if sus:
                        suspicious_imports.append({"dll": dll, "function": name, "reason": reason})
                    funcs.append({
                        "name": name,
                        "ordinal": imp.ordinal,
                        "iat_rva": f"0x{imp.address:X}" if imp.address else "N/A",
                        "suspicious": sus,
                        "suspicious_reason": reason,
                    })
            imports_out.append({"dll": dll, "functions": funcs})
    report["imports"] = imports_out
    report["suspicious_imports"] = suspicious_imports
    report["import_summary"] = {
        "total_dlls": len(imports_out),
        "total_functions": sum(len(d["functions"]) for d in imports_out),
        "suspicious_count": len(suspicious_imports),
    }

    # ── Exports ───────────────────────────────────────────────────────────
    exports_out = []
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT") and pe.DIRECTORY_ENTRY_EXPORT:
        for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            name = decode_str(sym.name) if sym.name else "N/A"
            exports_out.append({
                "name": name,
                "ordinal": sym.ordinal,
                "address": f"0x{sym.address:X}" if sym.address else "N/A",
                "forwarder": sym.forwarder if hasattr(sym, "forwarder") else None,
                "forwarder_string": decode_str(sym.forwarder) if hasattr(sym, "forwarder") and sym.forwarder else None,
            })
    report["exports"] = exports_out

    # ── Resources ─────────────────────────────────────────────────────────
    resources_out = []
    total_res_size = 0
    if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE") and pe.DIRECTORY_ENTRY_RESOURCE:
        def walk_resources(entries, type_name="", type_id=-1, depth=0):
            nonlocal total_res_size
            if not entries:
                return
            for entry in entries:
                has_dir = hasattr(entry, "directory") and entry.directory
                has_data = hasattr(entry, "data") and entry.data
                has_id = hasattr(entry, "id")

                if has_dir and depth == 0:
                    tid = entry.id if has_id else None
                    tname = RESOURCE_TYPE_NAMES.get(tid, f"ID_{tid}" if tid is not None else "UNKNOWN")
                    walk_resources(entry.directory.entries, tname, tid, depth + 1)
                elif has_dir and depth == 1:
                    walk_resources(entry.directory.entries, type_name, type_id, depth + 1)
                elif has_data:
                    size = entry.data.struct.Size
                    total_res_size += size
                    resources_out.append({
                        "type": type_name,
                        "type_id": type_id,
                        "size": size,
                        "size_human": fmt_size(size),
                        "offset_rva": f"0x{entry.data.struct.OffsetToData:X}",
                        "codepage": entry.data.struct.CodePage,
                    })
                elif has_dir:
                    walk_resources(entry.directory.entries, type_name, type_id, depth + 1)

        try:
            walk_resources(pe.DIRECTORY_ENTRY_RESOURCE.entries)
        except Exception:
            pass

    report["resources"] = resources_out
    report["resource_summary"] = {
        "total_entries": len(resources_out),
        "total_size": total_res_size,
        "total_size_human": fmt_size(total_res_size),
    }

    # ── Digital Signature ─────────────────────────────────────────────────
    certs = []
    if hasattr(pe, "DIRECTORY_ENTRY_SECURITY") and pe.DIRECTORY_ENTRY_SECURITY:
        for cert in pe.DIRECTORY_ENTRY_SECURITY:
            certs.append({"offset": f"0x{cert.Offset:X}", "size": cert.Size, "size_human": fmt_size(cert.Size)})
    report["digital_signature"] = {"present": len(certs) > 0, "certificates": certs}

    # ── TLS Callbacks ─────────────────────────────────────────────────────
    tls_cbs = []
    if hasattr(pe, "DIRECTORY_ENTRY_TLS") and pe.DIRECTORY_ENTRY_TLS:
        tls = pe.DIRECTORY_ENTRY_TLS
        if hasattr(tls, "CallBacks") and tls.struct.AddressOfCallBacks:
            tls_cbs.append(f"0x{tls.struct.AddressOfCallBacks:X}")
    report["tls"] = {"has_callbacks": len(tls_cbs) > 0, "callback_count": len(tls_cbs), "callbacks": tls_cbs}

    # ── Debug Directory ───────────────────────────────────────────────────
    dbg_entries = []
    if hasattr(pe, "DIRECTORY_ENTRY_DEBUG") and pe.DIRECTORY_ENTRY_DEBUG:
        for dbg in pe.DIRECTORY_ENTRY_DEBUG:
            dbg_entries.append({
                "type": dbg.struct.Type,
                "size": dbg.struct.SizeOfData,
                "timestamp": ts_to_str(dbg.struct.TimeDateStamp),
                "major_version": dbg.struct.MajorVersion,
                "minor_version": dbg.struct.MinorVersion,
            })
    report["debug"] = {"count": len(dbg_entries), "entries": dbg_entries}

    # ── Load Config (security cookies, SEH, etc.) ──────────────────────────
    loadcfg = {}
    if hasattr(pe, "DIRECTORY_ENTRY_LOAD_CONFIG") and pe.DIRECTORY_ENTRY_LOAD_CONFIG:
        lc = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
        loadcfg = {
            "size": lc.Size,
            "security_cookie": f"0x{lc.SecurityCookie:X}" if hasattr(lc, "SecurityCookie") else None,
            "seh_table_rva": f"0x{lc.SEHandlerTable:X}" if hasattr(lc, "SEHandlerTable") and lc.SEHandlerTable else None,
            "seh_count": lc.SEHandlerCount if hasattr(lc, "SEHandlerCount") else None,
            "guard_cf_function_table": f"0x{lc.GuardCFCheckFunctionPointer:X}" if hasattr(lc, "GuardCFCheckFunctionPointer") and lc.GuardCFCheckFunctionPointer else None,
        }
    report["load_config"] = loadcfg

    # ── Packer Detection ──────────────────────────────────────────────────
    packers = []
    high_ent_sections = []
    for sec in sections_out:
        name = sec["name"]
        if name in PACKER_SIGNATURES:
            pname, conf = PACKER_SIGNATURES[name]
            entry = {"section": name, "packer": pname, "confidence": conf}
            if entry not in packers:
                packers.append(entry)
        if sec["entropy"] > 7.2:
            high_ent_sections.append(name)

    suspicious_sec_names = []
    for sec in sections_out:
        n = sec["name"]
        if n in STANDARD_SECTIONS or n == "" or n in PACKER_SIGNATURES:
            continue
        suspicious_sec_names.append(n)

    # Also check for section anomalies: raw_size=0 but virtual_size>0 (typical of packed sections)
    section_anomalies = []
    for sec in sections_out:
        if sec["raw_size_bytes"] == 0 and sec["virtual_size_bytes"] > 0:
            section_anomalies.append(f"{sec['name']}: raw=0, virtual={sec['virtual_size']}")
        if sec["raw_size_bytes"] > 0 and sec["virtual_size_bytes"] > sec["raw_size_bytes"] * 10:
            section_anomalies.append(f"{sec['name']}: virtual >> raw ({sec['virtual_size_bytes']} vs {sec['raw_size_bytes']})")

    report["packer_detection"] = {
        "detected": bool(packers),
        "packers": packers,
        "high_entropy_sections": high_ent_sections,
        "suspicious_section_names": suspicious_sec_names,
        "section_anomalies": section_anomalies,
    }

    # ── Anomaly Detection ──────────────────────────────────────────────────
    anomalies = []

    # Entry point in suspicious section
    ep_rva = oh.AddressOfEntryPoint
    ep_section = None
    for sec in sections_out:
        va = int(sec["virtual_address"], 16)
        vs = sec["virtual_size_bytes"]
        if va <= ep_rva < va + vs:
            ep_section = sec["name"]
            break
    if ep_section and ep_section in PACKER_SIGNATURES:
        anomalies.append(f"EP in packer section '{ep_section}'")
    if ep_section and ep_section in suspicious_sec_names:
        anomalies.append(f"EP in unusual section '{ep_section}'")

    # Section alignment unusual
    if oh_data["section_alignment_val"] == 0x1000 or oh_data["section_alignment_val"] == 0x200:
        pass  # normal
    elif oh_data["section_alignment_val"] < 0x200:
        anomalies.append(f"Unusual small section alignment ({oh_data['section_alignment_val']:#x})")
    elif oh_data["section_alignment_val"] > 0x10000:
        anomalies.append(f"Unusual large section alignment ({oh_data['section_alignment_val']:#x})")

    # Subsystem mismatch (DLL with GUI, etc.)
    if fh.Characteristics & 0x2000 and oh.Subsystem == 3:
        anomalies.append("DLL with Console subsystem (unusual)")
    if fh.Characteristics & 0x2000 and oh.Subsystem == 1:
        anomalies.append("DLL with Native subsystem (unusual)")

    # Timestamp zero
    if fh.TimeDateStamp == 0 or fh.TimeDateStamp == 0x4A5BD03F or fh.TimeDateStamp == 0x4A5Bd03F:
        anomalies.append("Compile timestamp is zero or common default")

    report["anomalies"] = anomalies

    # ── Risk Scoring ──────────────────────────────────────────────────────
    score = 0
    factors = []

    # Suspicious imports: +10 each, up to +50
    n = len(suspicious_imports)
    imp_points = min(n, 5) * 10
    if imp_points:
        score += imp_points
        factors.append(f"Suspicious imports: {n} found (+{imp_points})")

    # High entropy sections: +20 each, up to +40
    n_he = len(high_ent_sections)
    he_points = min(n_he, 2) * 20
    if he_points:
        score += he_points
        factors.append(f"High-entropy sections: {n_he} sections ({', '.join(high_ent_sections)}) (+{he_points})")

    # Known packer: +30
    if packers:
        score += 30
        factors.append(f"Packer detected: {', '.join(p['packer'] for p in packers)} (+30)")

    # No exports + high entropy: +15
    if not exports_out and high_ent_sections:
        score += 15
        factors.append("No exports with high-entropy sections (+15)")

    # Future / anomalous timestamp
    now = datetime.now(timezone.utc).timestamp()
    if fh.TimeDateStamp > now + 86400:
        score += 25
        factors.append(f"Future timestamp ({ts_to_str(fh.TimeDateStamp)}) (+25)")
    elif fh.TimeDateStamp == 0:
        score += 10
        factors.append("Timestamp is zero (+10)")

    # Try to parse timestamp to check for pre-2000
    try:
        ts_dt = datetime.fromtimestamp(fh.TimeDateStamp, tz=timezone.utc)
        if ts_dt.year < 2000:
            score += 5
            factors.append(f"Timestamp before 2000 ({ts_dt.year}) (+5)")
    except Exception:
        score += 5
        factors.append(f"Invalid timestamp (+5)")

    # Suspicious section names
    if suspicious_sec_names:
        score += 10
        factors.append(f"Unusual section names: {suspicious_sec_names} (+10)")

    # Section anomalies
    if section_anomalies:
        score += 10
        factors.append(f"Section anomalies: {section_anomalies} (+10)")

    # TLS callbacks
    if tls_cbs:
        score += 15
        factors.append(f"TLS callbacks present ({len(tls_cbs)}) (+15)")

    # No digital signature (for EXEs)
    if not certs and oh.Subsystem in (2, 3) and not (fh.Characteristics & 0x2000):
        score += 5
        factors.append("No digital signature (+5)")

    # Overall high file entropy
    if report["overall_entropy"] > 7.2:
        score += 15
        factors.append(f"Overall file entropy > 7.2 ({report['overall_entropy']:.2f}) (+15)")

    score = max(0, min(score, 100))

    if score >= 70:
        level = "HIGH"
    elif score >= 40:
        level = "MEDIUM"
    else:
        level = "LOW"

    report["risk_assessment"] = {"score": score, "level": level, "factors": factors}

    return report


# ─── Terminal Output ────────────────────────────────────────────────────────

RED = Fore.RED
GREEN = Fore.GREEN
YELLOW = Fore.YELLOW
CYAN = Fore.CYAN
MAGENTA = Fore.MAGENTA
RESET = Style.RESET_ALL
BOLD = Style.BRIGHT


def _section_bar(sections_out: list) -> str:
    parts = []
    for sec in sections_out:
        color = RED if sec["entropy"] > 7.2 else (YELLOW if sec["entropy"] > 6.0 else GREEN)
        parts.append(f"{color}{sec['name']}{RESET}")
    return " | ".join(parts)


def print_summary(r: dict):
    fi = r["file_info"]
    fh = r["file_header"]
    oh = r["optional_header"]
    ra = r["risk_assessment"]
    hs = r["hashes"]

    line = "=" * 60
    sub = "-" * 60

    print()
    print(f"{BOLD}{line}{RESET}")
    print(f"  PE Binary Dissector - Analysis Report")
    print(f"{BOLD}{sub}{RESET}")
    print()

    # File Identity
    print(f"{CYAN}[>] FILE IDENTITY{RESET}")
    print(f"  Filename     : {fi['filename']}")
    print(f"  Size         : {fi['file_size_human']} ({fi['file_size']:,} bytes)")
    print(f"  MD5          : {hs['md5']}")
    print(f"  SHA1         : {hs['sha1']}")
    print(f"  SHA256       : {hs['sha256']}")

    # Headers
    print()
    print(f"{CYAN}[>] HEADERS{RESET}")
    print(f"  Machine      : {fh['machine']}")
    print(f"  Subsystem    : {oh['subsystem']}")
    print(f"  Sections     : {fh['number_of_sections']}")
    print(f"  Linker       : {oh['linker_version']}")
    print(f"  OS Version   : {oh['os_version']}")
    print(f"  Entry Point  : {oh['entry_point']}")
    print(f"  Image Base   : {oh['image_base']}")
    print(f"  PE Format    : {oh['magic']}")
    print(f"  Timestamp    : {fh['timestamp']}")
    print(f"  Rich Header  : {'Yes' if fh['rich_header']['present'] else 'No'}")

    char_flags = [c["name"] for c in fh["characteristics"]]
    if char_flags:
        print(f"  Char Flags   : {', '.join(char_flags)}")

    dll_flags = [d["name"] for d in oh["dll_characteristics"]]
    if dll_flags:
        print(f"  DLL Flags    : {', '.join(dll_flags)}")

    # Sections
    print()
    print(f"{CYAN}[>] SECTIONS{RESET}")
    print(f"  {_section_bar(r['sections'])}")
    header_line = f"  {'Name':<12} {'VA':<10} {'Raw':<10} {'Virt':<10} {'Entropy':<12} {'Perms':<6} {'Packed?'}"
    print(f"  {header_line}")
    print(f"  {'-'*len(header_line)}")
    for sec in r["sections"]:
        ent_color = RED if sec["entropy"] > 7.2 else (YELLOW if sec["entropy"] > 6.0 else GREEN)
        packed = f"{RED}[YES]{RESET}" if sec["is_packed_section"] else f"{GREEN}[--]{RESET}"
        bar = entropy_bar(sec["entropy"])
        print(f"  {sec['name']:<12} {sec['virtual_address']:<10} {sec['raw_size']:<10} {sec['virtual_size']:<10} {ent_color}{sec['entropy']:<6.4f}{RESET} {bar} {sec['permissions']:<6} {packed}")
    print()
    overall_ent = r["overall_entropy"]
    ent_color = RED if overall_ent > 7.2 else (YELLOW if overall_ent > 6.0 else GREEN)
    if overall_ent > 7.2:
        ent_warn = "[!] LIKELY PACKED/ENCRYPTED"
    elif overall_ent > 6.0:
        ent_warn = "[*] MODERATE ENTROPY"
    else:
        ent_warn = "[+] NORMAL"
    print(f"  File Entropy : {ent_color}{overall_ent:.4f} {entropy_bar(overall_ent)} {ent_warn}{RESET}")

    # Imports
    print()
    print(f"{CYAN}[>] IMPORTS ({r['import_summary']['total_dlls']} DLLs, {r['import_summary']['total_functions']} functions){RESET}")
    if r["suspicious_imports"]:
        print(f"  {RED}[!] {r['import_summary']['suspicious_count']} Suspicious import(s):{RESET}")
        for si in r["suspicious_imports"][:10]:
            print(f"    {RED}{si['dll']}!{si['function']}{RESET} -> {si['reason']}")
        if len(r["suspicious_imports"]) > 10:
            print(f"    ... and {len(r['suspicious_imports']) - 10} more")
    for dll in r["imports"][:8]:
        susp = sum(1 for f in dll["functions"] if f["suspicious"])
        tag = f" {RED}[{susp} susp]{RESET}" if susp else ""
        print(f"  {YELLOW}{dll['dll']}{RESET}{tag}")
        for func in dll["functions"][:8]:
            if func["suspicious"]:
                print(f"    {RED}[!] {func['name']}{RESET}")
            else:
                print(f"    {func['name']}")
        if len(dll["functions"]) > 8:
            print(f"    ... +{len(dll['functions']) - 8} more")
    if len(r["imports"]) > 8:
        print(f"  ... +{len(r['imports']) - 8} more DLLs")

    # Exports
    print()
    print(f"{CYAN}[>] EXPORTS{RESET}")
    if r["exports"]:
        print(f"  Total: {len(r['exports'])} symbol(s)")
        for exp in r["exports"][:15]:
            fwd = f" -> {exp['forwarder_string']}" if exp.get("forwarder_string") else ""
            print(f"  [{exp['ordinal']:>5}] {exp['name']}{fwd}")
        if len(r["exports"]) > 15:
            print(f"  ... and {len(r['exports']) - 15} more")
    else:
        print(f"  {YELLOW}No exports{RESET}")

    # Resources
    print()
    print(f"{CYAN}[>] RESOURCES{RESET}")
    rs = r["resource_summary"]
    if r["resources"]:
        print(f"  Total: {rs['total_entries']} entries, {rs['total_size_human']}")
        types = {}
        for res in r["resources"]:
            types.setdefault(res["type"], []).append(res)
        for tname, items in sorted(types.items()):
            total = sum(i["size"] for i in items)
            print(f"  {YELLOW}{tname}{RESET}: {len(items)} entries, {fmt_size(total)}")
    else:
        print(f"  {YELLOW}No resources{RESET}")

    # Packer Detection
    print()
    print(f"{CYAN}[>] PACKER DETECTION{RESET}")
    pd = r["packer_detection"]
    if pd["detected"]:
        for p in pd["packers"]:
            conf_str = "HIGH" if p["confidence"] == 3 else ("MEDIUM" if p["confidence"] == 2 else "LOW")
            print(f"  {RED}[!] {p['packer']} detected [{conf_str} confidence] (section: {p['section']}){RESET}")
    if pd["high_entropy_sections"]:
        print(f"  {RED}[!] High entropy sections: {', '.join(pd['high_entropy_sections'])}{RESET}")
    if pd["suspicious_section_names"]:
        print(f"  {YELLOW}[!] Unusual section names: {', '.join(pd['suspicious_section_names'])}{RESET}")
    if pd["section_anomalies"]:
        print(f"  {YELLOW}[!] Section anomalies:{RESET}")
        for a in pd["section_anomalies"]:
            print(f"    - {a}")
    if not any([pd["detected"], pd["high_entropy_sections"], pd["suspicious_section_names"], pd["section_anomalies"]]):
        print(f"  {GREEN}[+] No packers or section anomalies detected{RESET}")

    # Security
    print()
    print(f"{CYAN}[>] SECURITY & MISC{RESET}")
    sig = r["digital_signature"]
    print(f"  Digital Signature: {'[+] Present' if sig['present'] else '[-] Not signed'}")
    tls = r["tls"]
    print(f"  TLS Callbacks    : {'[!] ' + str(tls['callback_count']) if tls['has_callbacks'] else '[-] None'}")
    print(f"  Debug Info       : {r['debug']['count']} entries")
    print(f"  Load Config      : {'[+] Present' if r['load_config'] else '[-] None'}")

    # Anomalies
    if r["anomalies"]:
        print(f"\n  {YELLOW}[!] Anomalies:{RESET}")
        for a in r["anomalies"]:
            print(f"    - {a}")

    # Risk Assessment
    print()
    print(f"{CYAN}[>] RISK ASSESSMENT{RESET}")
    score = ra["score"]
    level = ra["level"]
    if level == "HIGH":
        sl_color = RED
    elif level == "MEDIUM":
        sl_color = YELLOW
    else:
        sl_color = GREEN

    print(f"  {BOLD}{'Score':<16}{sl_color}{score}/100{RESET}")
    print(f"  {'Level':<16}{sl_color}{level}{RESET}")
    if ra["factors"]:
        print(f"  Factors:")
        for f in ra["factors"]:
            print(f"    - {f}")

    print()
    print(f"{BOLD}{line}{RESET}")
    print()


# ─── Main CLI ───────────────────────────────────────────────────────────────

def resolve_paths(patterns):
    files = []
    for p in patterns:
        p = os.path.expanduser(p)
        if os.path.isfile(p):
            files.append(os.path.normpath(p))
        elif os.path.isdir(p):
            for root, _, names in os.walk(p):
                for n in names:
                    fp = os.path.join(root, n)
                    if os.path.isfile(fp):
                        files.append(os.path.normpath(fp))
        else:
            # Handle glob pattern (may be absolute or relative)
            p_dir = os.path.dirname(p) or "."
            p_pat = os.path.basename(p)
            if os.path.isabs(p):
                matched = list(Path(p_dir).glob(p_pat))
            else:
                matched = list(Path(".").glob(p))
            if matched:
                files.extend(os.path.normpath(str(m)) for m in matched if m.is_file())
            else:
                print(f"[-] No match: {p}")
    seen = set()
    result = []
    for f in files:
        if f not in seen:
            seen.add(f)
            result.append(f)
    return result


def main():
    parser = argparse.ArgumentParser(
        description="PE Binary Dissector - Deep Static Analysis of Windows PE Files",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  pe_dissector.py malware.exe\n"
            "  pe_dissector.py malware.exe -o report.json\n"
            "  pe_dissector.py *.exe dlls\\\n"
            "  pe_dissector.py samples/ --csv summary.csv\n"
            "  pe_dissector.py malware.exe -o - --minimal\n"
        ),
    )
    parser.add_argument("files", nargs="*", metavar="PATH", help="PE files, directories, or globs to analyze")
    parser.add_argument("-o", "--output", help="JSON output path (use '-' for stdout; auto-named for multi-file)")
    parser.add_argument("--csv", help="Export batch summary to CSV file")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI color")
    parser.add_argument("--quiet", "-q", action="store_true", help="Suppress per-file terminal output (summary only)")
    parser.add_argument("--minimal", action="store_true", help="Print JSON only, no terminal summary")
    parser.add_argument("--pretty", action="store_true", default=True, help="Pretty-print JSON (default: on)")
    parser.add_argument("--no-pretty", action="store_false", dest="pretty", help="Compact JSON")

    args = parser.parse_args()

    if not args.files:
        parser.print_help()
        print(f"\n{YELLOW}[!]{RESET} No files given. Pass PE files, directories, or globs as arguments.")
        print(f"  pe_dissector.py malware.exe")
        print(f"  pe_dissector.py *.exe *.dll")
        print(f"  pe_dissector.py ./suspicious/")
        sys.exit(0)

    if args.no_color:
        for _k in ("RED", "GREEN", "YELLOW", "CYAN", "MAGENTA", "RESET", "BOLD"):
            globals()[_k] = ""

    files = resolve_paths(args.files)
    if not files:
        sys.exit("[-] No valid PE files found.")

    multi = len(files) > 1
    if multi and args.output and args.output != "-":
        out_dir = os.path.dirname(args.output) or "."
        out_base = os.path.splitext(os.path.basename(args.output))[0]
    else:
        out_dir = out_base = None

    if not args.minimal and not args.quiet:
        print(f"{CYAN}[*]{RESET} {len(files)} file(s) to analyze\n")

    all_reports = []
    err_count = 0

    for i, fpath in enumerate(files):
        label = f"{YELLOW}[{i+1}/{len(files)}]{RESET} " if multi else ""
        if not args.minimal and not args.quiet:
            print(f"{label}{CYAN}[>]{RESET} {os.path.basename(fpath)}  ({fmt_size(os.path.getsize(fpath))})")

        try:
            report = analyze_pe(fpath)
        except pefile.PEFormatError as e:
            print(f"  {RED}[PE ERROR]{RESET} {e}")
            err_count += 1
            continue
        except Exception as e:
            print(f"  {RED}[ERROR]{RESET} {e}")
            err_count += 1
            continue

        all_reports.append(report)

        # Per-file JSON output
        out_path = None
        if args.output == "-":
            out_path = "-"
        elif multi and out_dir:
            src_name = os.path.splitext(report['file_info']['filename'])[0]
            out_path = os.path.join(out_dir, f"{out_base}_{src_name}.json")
        elif args.output:
            out_path = args.output

        if out_path:
            json_str = json.dumps(report, indent=2, default=str) if args.pretty else json.dumps(report, default=str)
            if out_path == "-":
                if multi:
                    print(json_str)
                else:
                    print(json_str)
            else:
                with open(out_path, "w", encoding="utf-8") as f:
                    f.write(json_str)
                if not args.minimal and not args.quiet:
                    print(f"  {GREEN}[+]{RESET} Report: {out_path}")

        if not args.minimal and not args.quiet:
            print_summary(report)

    # Batch summary
    if multi and all_reports:
        _print_batch_summary(all_reports)

        if args.csv:
            _export_csv(all_reports, args.csv)

    elif multi and err_count > 0:
        print(f"\n{YELLOW}{err_count} file(s) failed to analyze{RESET}")

    if not args.minimal and not args.quiet:
        if multi:
            print(f"{CYAN}[*]{RESET} {len(all_reports)}/{len(files)} files analyzed ({err_count} errors)")


def _print_batch_summary(reports):
    line = "=" * 70
    print()
    print(f"{BOLD}{line}{RESET}")
    print(f"{BOLD}  BATCH SUMMARY - {len(reports)} file(s){RESET}")
    print(f"{BOLD}{line}{RESET}")
    header = f"  {'File':<30} {'Sections':<10} {'Entropy':<10} {'Imports':<10} {'Susp':<8} {'Risk':<8} {'Level'}"
    print(f"{BOLD}{header}{RESET}")
    print(f"  {'-'*70}")
    for r in reports:
        fi = r["file_info"]
        ra = r["risk_assessment"]
        im = r["import_summary"]
        sec = r["sections"]
        high_ent = sum(1 for s in sec if s["entropy"] > 7.2)
        ent_label = f"{r['overall_entropy']:.2f}"
        if high_ent:
            ent_label = f"{RED}{ent_label}{RESET}"
        elif r['overall_entropy'] > 6.0:
            ent_label = f"{YELLOW}{ent_label}{RESET}"
        else:
            ent_label = f"{GREEN}{ent_label}{RESET}"

        risk_color = RED if ra["score"] >= 70 else (YELLOW if ra["score"] >= 40 else GREEN)
        level_color = RED if ra["level"] == "HIGH" else (YELLOW if ra["level"] == "MEDIUM" else GREEN)
        print(f"  {fi['filename']:<30} {len(sec):<10} {ent_label:<10} {im['total_functions']:<10} {im['suspicious_count']:<8} {risk_color}{ra['score']:<8}{RESET} {level_color}{ra['level']}{RESET}")
    print()


def _export_csv(reports, path):
    import csv
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["filename", "size", "machine", "subsystem", "sections", "imports", "suspicious_imports",
                     "exports", "overall_entropy", "packer_detected", "risk_score", "risk_level",
                     "md5", "sha256"])
        for r in reports:
            fi = r["file_info"]
            fh = r["file_header"]
            oh = r["optional_header"]
            ra = r["risk_assessment"]
            im = r["import_summary"]
            pd = r["packer_detection"]
            w.writerow([
                fi["filename"], fi["file_size"], fh["machine"], oh["subsystem"],
                len(r["sections"]), im["total_functions"], im["suspicious_count"],
                len(r["exports"]), r["overall_entropy"],
                "Yes" if pd["detected"] or pd["high_entropy_sections"] else "No",
                ra["score"], ra["level"],
                r["hashes"]["md5"], r["hashes"]["sha256"],
            ])
    print(f"{GREEN}[+]{RESET} CSV summary: {path}")


if __name__ == "__main__":
    main()
