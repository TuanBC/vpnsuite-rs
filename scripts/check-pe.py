#!/usr/bin/env python3
"""Fail unless each Windows program is hardened:

    ASLR (64-bit), DEP, Control Flow Guard, CET shadow stacks.

usage: check-pe.py PROGRAM...
"""
import struct
import sys


def missing(data):
    """The protections that a 64-bit PE image lacks, and ValueError if it is none."""

    def number(form, offset):
        return struct.unpack_from("<" + form, data, offset)[0]

    if data[:2] != b"MZ":
        raise ValueError("not a Windows program")
    pe = number("I", 0x3C)
    if data[pe : pe + 4] != b"PE\0\0":
        raise ValueError("not a Windows program")
    sections, optional_size = number("H", pe + 6), number("H", pe + 20)
    optional = pe + 24
    if number("H", optional) != 0x20B:
        raise ValueError("not a 64-bit program")

    table = optional + optional_size
    mapped = [struct.unpack_from("<IIII", data, table + 40 * i + 8) for i in range(sections)]

    def offset(address):  # in the file, of an address in memory
        for _, start, size, raw in mapped:
            if start <= address < start + size:
                return raw + address - start
        raise ValueError(f"address {address:#x} is in no section")

    def directory(index):  # (address, size)
        if index >= number("I", optional + 108):
            return 0, 0
        return struct.unpack_from("<II", data, optional + 112 + 8 * index)

    flags = number("H", optional + 70)
    lacks = [
        name
        for bit, name in ((0x40, "ASLR"), (0x20, "64-bit ASLR"), (0x100, "DEP"), (0x4000, "Control Flow Guard"))
        if not flags & bit
    ]

    # The flag above only says so. The table of allowed targets must be there, too.
    address, size = directory(10)  # load configuration
    guard = 0
    if address:
        start = offset(address)
        if min(size, number("I", start)) >= 148:
            guard = number("I", start + 144)
    if not guard & 0x100:  # IMAGE_GUARD_CF_INSTRUMENTED
        lacks.append("Control Flow Guard checks")

    cet = 0
    address, size = directory(6)  # debug directory
    for entry in range(offset(address), offset(address) + size, 28) if address else ():
        if number("I", entry + 12) == 20:  # extended characteristics
            cet = number("I", number("I", entry + 24))
    if not cet & 1:  # CET_COMPAT
        lacks.append("CET shadow stacks")
    return lacks


def main(paths):
    failed = False
    for path in paths:
        with open(path, "rb") as file:
            data = file.read()
        try:
            lacks = missing(data)
        except (ValueError, struct.error) as error:
            lacks = [f"could not be read: {error}"]
        failed |= bool(lacks)
        print(f"{path}: {'lacks ' + ', '.join(lacks) if lacks else 'hardened'}")
    sys.exit(1 if failed or not paths else 0)


if __name__ == "__main__":
    main(sys.argv[1:])
