"""Independent disassembly of a VA range from the file bytes (pefile + Capstone).

  python dis.py <image> <32|64> <start hex> <end hex>
Reads the image as data; never loads or executes it.
"""
import sys

import capstone
import pefile


def main():
    path, bits, start, end = sys.argv[1], int(sys.argv[2]), int(sys.argv[3], 16), int(sys.argv[4], 16)
    pe = pefile.PE(path, fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    data = pe.get_data(start - base, end - start)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32 if bits == 32 else capstone.CS_MODE_64)
    for insn in md.disasm(data, start):
        print(f'{insn.address:#x}: {insn.bytes.hex():<20} {insn.mnemonic} {insn.op_str}')


if __name__ == '__main__':
    main()
