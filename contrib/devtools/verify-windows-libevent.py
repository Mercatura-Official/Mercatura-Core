#!/usr/bin/env python3
# Copyright (c) 2026 The Mercatura Core developers
# Distributed under the MIT software license, see the accompanying file COPYING.

"""Verify Libevent DLL provenance in a Windows installer and portable ZIP."""

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import tempfile
import zipfile


LIBEVENT_DLL = re.compile(r"(?:lib)?event(?:_core|_extra|_openssl|_pthreads)?\.dll", re.IGNORECASE)
CORE_NAMES = {"event_core.dll", "libevent_core.dll", "event.dll", "libevent.dll"}
EXTRA_NAMES = {"event_extra.dll", "libevent_extra.dll", "event.dll", "libevent.dll"}
DAEMON_NAMES = {"mercaturad.exe", "mercatura-qt.exe"}


def inspect(entries, read, expected, objdump, work):
    files = {}
    dlls = {}
    executables = {}
    for entry in entries:
        location = PurePosixPath(entry.replace("\\", "/").lower())
        if not (LIBEVENT_DLL.fullmatch(location.name) or location.name in DAEMON_NAMES):
            continue
        if location in files:
            raise ValueError(f"Duplicate payload path {entry}")
        data = read(entry)
        files[location] = data
        if LIBEVENT_DLL.fullmatch(location.name):
            digest = hashlib.sha256(data).hexdigest()
            if expected.get(location.name) != digest:
                raise ValueError(f"{entry} differs from the verified build DLL")
            dlls[str(location)] = digest

    for location, data in files.items():
        if location.name not in DAEMON_NAMES and not LIBEVENT_DLL.fullmatch(location.name):
            continue
        binary = work / location.name
        binary.write_bytes(data)
        headers = subprocess.check_output([objdump, "-p", str(binary)], text=True)
        imports = {name.lower() for name in re.findall(r"DLL Name:\s+(\S+)", headers)
                   if LIBEVENT_DLL.fullmatch(name)}
        for name in imports:
            if location.with_name(name) not in files:
                raise ValueError(f"{location} imports {name}, which is missing beside the binary")
        if location.name in DAEMON_NAMES:
            if not CORE_NAMES.intersection(imports) or not EXTRA_NAMES.intersection(imports):
                raise ValueError(f"{location} is missing its dynamic Libevent imports")
            executables[str(location)] = sorted(imports)
    if {PurePosixPath(name).name for name in executables} != DAEMON_NAMES:
        raise ValueError("Both the daemon and Qt executable must be present")
    return {"dll_sha256": dlls, "executable_imports": executables}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dll-dir", type=Path, required=True, help="Release DLLs from a verified 2.1.13-stable build")
    parser.add_argument("--installer", type=Path, required=True)
    parser.add_argument("--zip", type=Path, required=True)
    parser.add_argument("--sevenzip", default="7z")
    parser.add_argument("--objdump", default="objdump")
    args = parser.parse_args()

    binaries = {path.name.lower(): path.read_bytes() for path in args.dll_dir.iterdir()
                if path.is_file() and LIBEVENT_DLL.fullmatch(path.name)}
    if not any(b"2.1.13-stable\0" in data for name, data in binaries.items() if name in CORE_NAMES):
        parser.error("The verified build DLLs must identify as Libevent 2.1.13-stable")
    expected = {name: hashlib.sha256(data).hexdigest() for name, data in binaries.items()}
    listing = subprocess.check_output([args.sevenzip, "l", "-tnsis", "-slt", str(args.installer)], text=True)
    _, separator, payload = listing.partition("----------\n")
    if not separator:
        parser.error("Unable to identify the installer payload")
    entries = re.findall(r"^Path = (.+)$", payload, flags=re.MULTILINE)

    def read_installer(entry):
        return subprocess.check_output([args.sevenzip, "e", "-tnsis", "-so", "-spd", str(args.installer), entry])

    with tempfile.TemporaryDirectory(prefix="mercatura-windows-libevent-") as directory:
        work = Path(directory)
        installer = inspect(entries, read_installer, expected, args.objdump, work)
        with zipfile.ZipFile(args.zip) as archive:
            portable = inspect(archive.namelist(), archive.read, expected, args.objdump, work)
    print(json.dumps({"installer": installer, "portable": portable}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
