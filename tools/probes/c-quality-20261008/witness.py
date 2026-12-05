"""Independent C/CPU controls. Compiles generated C; never loads targets natively."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import re
import struct
import subprocess
import sys

import pefile
import unicorn as uc
from unicorn.x86_const import *

DATA, STACK, STOP, PROVIDER, GDT = 0x300000, 0x108000, 0x200000, 0x380000, 0x370000
REGS32 = [UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ECX, UC_X86_REG_EDX,
          UC_X86_REG_ESI, UC_X86_REG_EDI, UC_X86_REG_EBP]
REGS64 = [UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX,
          UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_RBP, UC_X86_REG_R8,
          UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11, UC_X86_REG_R12,
          UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15]
# CS-0 entry-input providers: `__vect_entry_<reg>()` reads the value the
# register had when the function was entered, which `run` records at
# PROVIDER + 0x100 + 8 * index; `__vect_return_address()` reads the return
# address `run` pushed (STOP), recorded at PROVIDER + 0x80.
ENTRY32 = ['eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi']
ENTRY64 = ['rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi',
           'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15']
FLAGS = {'cf': 0, 'pf': 2, 'af': 4, 'zf': 6, 'sf': 7, 'of': 11}
ENTRY_NAMES = ENTRY32 + ENTRY64 + [f'xmm{i}' for i in range(16)] + list(FLAGS)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Witness:
    def __init__(self, root):
        self.root = root
        self.receipts = []
        self.results = []
        self.failures = []
        self.controls = []

    def compile(self, source, bits, opt, tag):
        folder = self.root / 'compiled' / tag / f'O{opt}'
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / 'exact.c'
        # These providers are the explicit environment contract, controlled per run.
        providers = ''.join(f'uint64_t __vect_{segment}_base(void) {{ return *(volatile uint64_t *)0x{PROVIDER:X}; }}\n'
                            for segment in ('fs', 'gs') if f'__vect_{segment}_base' in source)
        # CS-0 entry inputs: the register value at entry of the emitted function.
        for ty, name, reg in re.findall(r'^(\w+) (__vect_entry_(\w+))\(void\);$', source, re.M):
            slot = PROVIDER + 0x100 + 8 * ENTRY_NAMES.index(reg)
            providers += f'{ty} {name}(void) {{ return ({ty})*(volatile uint64_t *)0x{slot:X}; }}\n'
        for ty in re.findall(r'^(\w+) __vect_return_address\(void\);$', source, re.M):
            providers += (f'{ty} __vect_return_address(void) '
                          f'{{ return ({ty})*(volatile uint64_t *)0x{PROVIDER + 0x80:X}; }}\n')
        path.write_text(source + '\n' + providers, encoding='utf-8')
        function = re.search(r'\b(sub_[A-F0-9]+)\(', source).group(1)
        obj, dll = folder / 'exact.obj', folder / 'exact.dll'
        target = 'i686-pc-windows-msvc' if bits == 32 else 'x86_64-pc-windows-msvc'
        for cmd in [ ['clang', '-target', target, '-std=c11', '-ffreestanding',
                      '-fno-stack-protector', f'-O{opt}', '-Wall', '-Wuninitialized',
                      '-Wno-int-conversion', '-c', str(path), '-o', str(obj)],
                     ['lld-link', '/dll', '/noentry', '/nodefaultlib', '/base:0x400000',
                      '/out:' + str(dll), '/export:' + function, str(obj)] ]:
            p = subprocess.run(cmd, capture_output=True, text=True, encoding='utf-8', errors='replace')
            self.receipts.append({'command': cmd, 'returncode': p.returncode,
                                  'stderr': p.stderr, 'source_sha256': sha(path)})
            if p.returncode:
                raise RuntimeError(p.stderr)
        pe = pefile.PE(str(dll))
        addr = next(pe.OPTIONAL_HEADER.ImageBase + s.address for s in pe.DIRECTORY_ENTRY_EXPORT.symbols
                    if s.name.decode() == function)
        return machine(bits, pe=pe), addr

    def compare(self, tag, case, source, original, emitted, expected):
        source_ok = original.get('return') == expected and 'error' not in original
        equal = original == emitted and source_ok
        self.results.append({'tag': tag, 'case': case, 'source_original_equal': source_ok,
                             'original_c_equal': equal})
        if not equal:
            self.failures.append({'tag': tag, 'case': case, 'source': source,
                                  'expected': expected, 'original': original, 'emitted': emitted})

    def save(self):
        (self.root / 'witness-results.json').write_text(json.dumps({
            'checks': len(self.results), 'failures': self.failures, 'results': self.results, 'falsifiers': self.controls,
            'compilers': self.receipts,
            'limits': 'Controlled x86/x64 emulation, return and mapped data writes; no native DLL loading, '
                      'Windows/WOW64 execution, exception/ABI/alignment/whole-program completeness claim.'
        }, indent=2) + '\n', encoding='utf-8')


def machine(bits, pe=None, code=None, origin=None):
    u = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_32 if bits == 32 else uc.UC_MODE_64)
    for addr, size in [(0, 4096), (0x100000, 0x10000), (STOP, 4096), (DATA, 0x20000),
                       (PROVIDER, 4096), (GDT, 4096)]:
        u.mem_map(addr, size)
    if pe is not None:
        base = pe.OPTIONAL_HEADER.ImageBase
        u.mem_map(base, (pe.OPTIONAL_HEADER.SizeOfImage + 4095) & ~4095)
        u.mem_write(base, pe.get_memory_mapped_image())
    else:
        u.mem_map(origin & ~4095, 8192)
        u.mem_write(origin, code)
    return u


def environment(u, bits, segment, base):
    if bits == 64:
        u.reg_write(UC_X86_REG_FS_BASE, base if segment == 'fs' else 0)
        u.reg_write(UC_X86_REG_GS_BASE, base if segment == 'gs' else 0)
    else:
        # 32-bit segment bases come from real descriptors, not ineffective FS_BASE writes.
        def descriptor(value, access=0x93):
            return struct.pack('<HHBBBB', 0xFFFF, value & 0xFFFF, (value >> 16) & 255,
                               access, 0xCF, (value >> 24) & 255)
        u.mem_write(GDT, bytes(8) + descriptor(0, 0x9B) + descriptor(0)
                    + descriptor(base if segment == 'fs' else 0)
                    + descriptor(base if segment == 'gs' else 0))
        u.reg_write(UC_X86_REG_GDTR, (0, GDT, 39, 0))
        for reg, selector in [(UC_X86_REG_CS, 8), (UC_X86_REG_DS, 16), (UC_X86_REG_ES, 16),
                              (UC_X86_REG_SS, 16), (UC_X86_REG_FS, 24), (UC_X86_REG_GS, 32)]:
            u.reg_write(reg, selector)
    u.mem_write(PROVIDER, base.to_bytes(8, 'little'))


def run(u, bits, addr, args=(), data=b'', aux=b'', original_register=False,
        segment='fs', base=0, env=0, ret_size=4, extra_data=()):
    width = bits // 8
    u.mem_write(0x100000, b'\xA5' * 0x10000)
    u.mem_write(DATA, b'\xCC' * 0x20000)
    u.mem_write(DATA, data)
    u.mem_write(DATA + 0x800, aux)
    for extra_addr, content in extra_data:
        u.mem_write(extra_addr, b'\xCC' * 4096)
        if content:
            u.mem_write(extra_addr, content)
    environment(u, bits, segment, base)
    u.mem_write(base + (0x30 if bits == 32 else 0x60), env.to_bytes(width, 'little'))
    for reg in REGS32 if bits == 32 else REGS64:
        u.reg_write(reg, 0x12345678)
    words = [STOP]
    if bits == 32:
        if original_register:
            u.reg_write(UC_X86_REG_ECX, args[0])
        else:
            words += list(args)
    else:
        for reg, value in zip((UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9), args):
            u.reg_write(reg, value)
        words += [0] * 4 + list(args[4:])
    u.mem_write(STACK, b''.join((x & ((1 << bits) - 1)).to_bytes(width, 'little') for x in words))
    u.reg_write(UC_X86_REG_ESP if bits == 32 else UC_X86_REG_RSP, STACK)
    record_entry(u, bits)
    try:
        u.emu_start(addr, STOP, count=100000)
        if u.reg_read(UC_X86_REG_EIP if bits == 32 else UC_X86_REG_RIP) != STOP:
            return {'error': 'instruction budget'}
        value = u.reg_read(UC_X86_REG_EAX if bits == 32 else UC_X86_REG_RAX)
        # 64-bit C return on x86 is EDX:EAX.
        if bits == 32 and ret_size == 8:
            value |= u.reg_read(UC_X86_REG_EDX) << 32
        out = {'return': value & ((1 << (8 * ret_size)) - 1),
               'data': bytes(u.mem_read(DATA, 4096)).hex()}
        if extra_data:
            out['extra_data'] = [bytes(u.mem_read(address, 4096)).hex() for address, _ in extra_data]
        return out
    except uc.UcError as error:
        return {'error': str(error)}


def record_entry(u, bits):
    """Entry register values for the `__vect_entry_<reg>()` providers."""
    u.mem_write(PROVIDER + 0x80, STOP.to_bytes(8, 'little'))
    names = ENTRY32 if bits == 32 else ENTRY64
    flags = u.reg_read(UC_X86_REG_EFLAGS)
    for i, name in enumerate(ENTRY_NAMES):
        if name in names or (name.startswith('xmm') and (bits == 64 or int(name[3:]) < 8)):
            value = u.reg_read(getattr(uc.x86_const, f'UC_X86_REG_{name.upper()}'))
        elif name in FLAGS:
            value = (flags >> FLAGS[name]) & 1
        else:
            value = 0
        u.mem_write(PROVIDER + 0x100 + 8 * i, (value & ((1 << 64) - 1)).to_bytes(8, 'little'))


def synthetic(w):
    rng = random.Random(0x647327)
    strings = [b'\0', b'A\0', b'AB\0', b'\x80\xff\x01\0', b'x' * 80 + b'\0']
    strings += [bytes(rng.randrange(1, 256) for _ in range(rng.randrange(1, 96))) + b'\0' for _ in range(128)]
    for folder in sorted((w.root / 'synthetic').iterdir()):
        name, bits = folder.name.split('-'); bits = int(bits)
        addr = 0x401000 if bits == 32 else 0x140001000
        orig = machine(bits, code=(folder / 'original.bin').read_bytes(), origin=addr)
        for variant in ['raw', 'typed']:
            for opt in [0, 2]:
                emitted, entry = w.compile((folder / f'{variant}.c').read_text(encoding='utf-8'), bits, opt, folder.name + '-' + variant)
                tag = f'{folder.name}/{variant}/O{opt}'
                if name in ['fs', 'gs']:
                    values = [0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF]
                    if bits == 64: values += [0x100000001, 0x8000000000000000, 0xFFFFFFFFFFFFFFFF]
                    for base in [0, DATA + 0x10000]:
                        for env in values:
                            opts = dict(segment=name, base=base, env=env, ret_size=bits // 8)
                            a = run(orig, bits, addr, **opts); b = run(emitted, bits, entry, **opts)
                            w.compare(tag, f'{base:x}/{env:x}', opts, a, b, env)
                else:
                    for i, value in enumerate(strings):
                        ptr = DATA + (0x100000000 if name == 'truncate' else 0)
                        expected = 0 if name.startswith('zero_') else value[0] if name == 'truncate' else sum(x for x in value[:-1] if name != 'branch' or x & 1)
                        ret = 8 if name.endswith('_8') else 4
                        a = run(orig, bits, addr, [ptr], data=value, original_register=bits == 32, ret_size=ret)
                        b = run(emitted, bits, entry, [ptr], data=value, ret_size=ret)
                        w.compare(tag, i, value.hex(), a, b, expected)
                print(tag, len(w.results), 'failures', len(w.failures), flush=True)


def layouts(w):
    for path in sorted((w.root / 'layouts').glob('*.c')):
        bits = 32 if '-32' in path.stem else 64
        for opt in [0, 2]:
            emitted, entry = w.compile(path.read_text(encoding='utf-8'), bits, opt, 'layout-' + path.stem)
            if path.stem.startswith('signed-') or path.stem == 'union-width':
                size = int(path.stem.rsplit('-', 1)[1]) if path.stem.startswith('signed-') else 4
                for value in [0, 1, (1 << (size * 8 - 1)) - 1, 1 << (size * 8 - 1), (1 << (size * 8)) - 1]:
                    out = run(emitted, bits, entry, [DATA], value.to_bytes(size, 'little'), ret_size=bits // 8)
                    w.compare(f'{path.stem}/O{opt}', value, 'load zero extension', out, out, value)


def real(w, previous):
    # Prior capture supplies only named source witnesses and physical parameter locations;
    # all C below comes from the newly built quality_probe.
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'gui-pipeline-20261008'))
    import semantic_review as old
    baseline = json.loads((previous / 'baseline.json').read_text(encoding='utf-8-sig'))
    for mode, image in old.SAMPLES.items():
        assert sha(image) == baseline['inputs'][mode]['sha256'], f'{mode} image changed; recapture baseline'
        assert sha(image.with_suffix('.pdb')) == baseline['inputs'][mode]['pdb_sha256'], f'{mode} PDB changed; recapture baseline'
    selected = json.loads((previous / 'selected-witnesses.json').read_text(encoding='utf-8-sig'))
    for mode, name, folder in [('x64', 'AppendStr', 'fresh-append-x64'),
                               ('x86', 'AppendStr', 'fresh-append-x86'),
                               ('x86', 'X_GetPeb', 'fresh-peb-x86'), ('x64', 'X_GetPeb', 'fresh-peb-x64')]:
        row = next(r for r in selected if r['mode'] == mode and r['name'] == name)
        bits = 32 if mode == 'x86' else 64
        orig = machine(bits, pe=pefile.PE(str(old.SAMPLES[mode])))
        for opt in [0, 2]:
            emitted, entry = w.compile((w.root / folder / 'current.c').read_text(encoding='utf-8'), bits, opt, folder)
            if name == 'AppendStr':
                for i, (args, data, aux, expected, _) in enumerate(list(old.cases(name, mode)) + list(append_cases())):
                    a = run(orig, bits, row['addr'], args, data, aux)
                    current = bind_current(w.root / folder, bits, args)
                    assert current == old.bind(row, args), 'binding changed; review the new physical ABI'
                    b = run(emitted, bits, entry, current, data, aux)
                    # Independently require the source reference's destination, including termination.
                    source_ok = 'data' in a and bytes.fromhex(a['data'])[:len(expected[1])] == expected[1]
                    w.compare(f'{folder}/O{opt}', i, args, a, b, expected[0] if source_ok else -1)
            else:
                for base in [0, DATA + 0x10000]:
                    for env in [0, 1, 0x7FFFFFFF, 0xFFFFFFFF] + ([0x100000001, 0xFFFFFFFFFFFFFFFF] if bits == 64 else []):
                        opts = dict(segment='fs' if bits == 32 else 'gs', base=base, env=env, ret_size=bits // 8)
                        a = run(orig, bits, row['addr'], **opts); b = run(emitted, bits, entry, **opts)
                        w.compare(f'{folder}/O{opt}', f'{base:x}/{env:x}', opts, a, b, env)
            print(folder, opt, len(w.results), 'failures', len(w.failures), flush=True)


def append_cases():
    rng = random.Random(0xA99E)
    for _ in range(256):
        capacity, position = rng.randrange(128), rng.randrange(128)
        data = rng.randbytes(128)
        aux = bytes(rng.randrange(1, 256) for _ in range(rng.randrange(96))) + b'\0'
        expected = bytearray(data)
        end = position
        if capacity:
            for byte in aux[:-1]:
                if end >= capacity-1:
                    break
                expected[end] = byte
                end += 1
            expected[end] = 0
        yield [DATA, capacity, position, DATA+0x800], data, aux, (end, bytes(expected)), True
    # Exact source uses signed int cap/pos. Upper register bits on x64 must
    # not turn a negative/zero low word into a valid capacity or position.
    caps = [0, 1, 2, 8, 127, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF,
            0x100000000, 0x100000001, 0xFFFFFFFF00000001]
    positions = [0, 1, 3, 127, 0x80000000, 0xFFFFFFFF]
    args_list = [[DATA, cap, pos, DATA+0x800] for cap in caps for pos in positions]
    args_list += [[dst, cap, pos, src] for dst, src in [(0, DATA+0x800), (DATA, 0), (0, 0)]
                  for cap in [1, 0x80000000] for pos in [0, 0xFFFFFFFF, 0x7FFFFFFF]]
    args_list += [[DATA, (rng.getrandbits(32) << 32) | rng.randrange(128),
                   (rng.getrandbits(32) << 32) | rng.randrange(128), DATA+0x800] for _ in range(64)]
    for args in args_list:
        dst, capacity, position, src = args
        capacity, position = ((x & 0x7FFFFFFF) - (x & 0x80000000) for x in (capacity, position))
        data, aux = rng.randbytes(256), b'\x80\xFF\x01ABC\0'
        expected = bytearray(data)
        if dst and src and capacity > 0 and position >= 0:
            for byte in aux[:-1]:
                if position >= capacity-1:
                    break
                expected[position] = byte
                position += 1
            expected[position] = 0
        yield args, data, aux, (position & 0xFFFFFFFF, bytes(expected)), True


def bind_current(folder, bits, args):
    params = json.loads((folder/'bindings.json').read_text(encoding='utf-8'))
    bound = []
    for param in params:
        location = param['loc']
        if 'register' in location:
            if bits == 32:
                assert location['register'] in (8, 16), 'unsupported original argument register'
                value = 0x12345678
            else:
                index = (8, 16, 64, 72).index(location['register'])
                value = args[index] if index < len(args) else 0x12345678
        else:
            offset = location['stack']
            index = offset // 4 - 1 if bits == 32 else offset // 8 - 1
            value = args[index] if index < len(args) else 0xA5A5A5A5
        bound.append(value)
    return bound


def immutable_homes(w):
    rng = random.Random(0xF1A6E)
    values = [(0, 0, 0, 0), (-1, -1, 0, 0),
              (-0x80000000, 0x7FFFFFFF, -0x80000000, 0x7FFFFFFF),
              (0x7FFFFFFE, -0x7FFFFFFF, 0x7FFFFFFF, -0x80000000)]
    values += [tuple(rng.randint(-10000, 10000) for _ in range(4)) for _ in range(128)]
    repo = Path(__file__).resolve().parents[3]
    for bits, address in [(32, 0x401170), (64, 0x1400011F0)]:
        path = repo/f'corpus/build/structs-x{"86" if bits == 32 else "64"}-Od.exe'
        folder = w.root/f'fresh-manhattan-{bits}'
        w.controls.append({'name': f'manhattan immutable homes x{bits}',
                           'image_sha256': sha(path), 'pdb_sha256': sha(path.with_suffix('.pdb'))})
        original = machine(bits, pe=pefile.PE(str(path)))
        text = (folder/'current.c').read_text(encoding='utf-8')
        if bits == 64:
            assert 'a0->x' in text and 'a1->y' in text, 'verified immutable typed reads were lost'
        for opt in [0, 2]:
            emitted, entry = w.compile(text, bits, opt, f'immutable-home-{bits}')
            for index, (ax, ay, bx, by) in enumerate(values):
                # Every source subtraction/abs/sum below is defined signed C.
                expected = abs(ax-bx) + abs(ay-by)
                assert expected <= 0x7FFFFFFF
                data = struct.pack('<ii', ax, ay)
                aux = struct.pack('<ii', bx, by)
                args = [DATA, DATA+0x800]
                a = run(original, bits, address, args, data, aux)
                b = run(emitted, bits, entry, bind_current(folder, bits, args), data, aux)
                w.compare(f'immutable-home-{bits}/O{opt}', index, [ax, ay, bx, by], a, b, expected)
            print(f'immutable-home-{bits}/O{opt}', len(w.results), 'failures', len(w.failures), flush=True)


def linked_current_bases(w):
    rng = random.Random(0xC0DE)
    lists = [[], [0], [1, -1], [-0x7FFFFFFF, 0x7FFFFFFF], [7]*64]
    lists += [[rng.randint(-10000, 10000) for _ in range(rng.randrange(65))] for _ in range(128)]
    repo = Path(__file__).resolve().parents[3]
    for bits in [32, 64]:
        folder = w.root/f'fresh-chain-{bits}'
        path = repo/f'corpus/build/structs-x{"86" if bits == 32 else "64"}-Od.exe'
        original = machine(bits, pe=pefile.PE(str(path)))
        high_base = 0xF0030000 if bits == 32 else 0x100300000
        original.mem_map(high_base, 8192)
        text = (folder/'current.c').read_text(encoding='utf-8')
        if bits == 64:
            assert '->value' in text and '->next' in text, 'current-pointer type views were lost'
        for opt in [0, 2]:
            emitted, entry = w.compile(text, bits, opt, f'chain-current-{bits}')
            emitted.mem_map(high_base, 8192)
            for base in [DATA, high_base]:
                for index, values in enumerate(lists):
                    stride = 8 if bits == 32 else 16
                    payload = b''.join(struct.pack('<i', value) + (bytes(4) if bits == 64 else b'')
                                       + (base+(i+1)*stride if i+1 < len(values) else 0).to_bytes(bits//8, 'little')
                                       for i, value in enumerate(values))
                    args = [base if values else 0]
                    opts = {'data': payload} if base == DATA else {'extra_data': [(base, payload)]}
                    a = run(original, bits, 0x401000 if bits == 32 else 0x140001000, args, **opts)
                    b = run(emitted, bits, entry, bind_current(folder, bits, args), **opts)
                    w.compare(f'chain-current-{bits}/O{opt}', f'{base:x}/{index}', values,
                              a, b, sum(values) & 0xFFFFFFFF)
            print(f'chain-current-{bits}/O{opt}', len(w.results), 'failures', len(w.failures), flush=True)


def hde_layout(w):
    c = (w.root / 'fresh-hde-x64/current.c').read_text(encoding='utf-8')
    prefix = c[:c.index('uint64_t sub_180022BF0(')]
    names = ['len', 'p_rep', 'p_lock', 'p_seg', 'p_66', 'p_67', 'rex', 'rex_w',
             'rex_r', 'rex_x', 'rex_b', 'opcode', 'opcode2', 'modrm', 'modrm_mod',
             'modrm_reg', 'modrm_rm', 'sib', 'sib_scale', 'sib_index', 'sib_base']
    fields = [(name, index, 1) for index, name in enumerate(names)]
    fields += [(f'imm.imm{width*8}', 21, width) for width in (1, 2, 4, 8)]
    fields += [(f'disp.disp{width*8}', 29, width) for width in (1, 2, 4)]
    fields += [('flags', 33, 4)]
    writes = '\n'.join(f'out[{index}] = (uint64_t)p->{name};'
                       for index, (name, _, _) in enumerate(fields))
    body = '\nuint64_t sub_401000(uint64_t a0) {\n TYPE *p = (TYPE *)a0;\n' \
           'uint64_t *out = (uint64_t *)(a0 + 0x100);\n' + writes + '\nreturn sizeof(*p);\n}\n'
    generated = prefix + body.replace('TYPE', 'struct hde64s')
    repo = Path(__file__).resolve().parents[3]
    header = Path(os.environ.get('VECTRE_PROBE_HDE64_H', repo/'target/private-inputs/hde64.h')).resolve()
    w.controls.append({'name': 'hde source-header identity', 'path': str(header),
                       'sha256': sha(header), 'pstdint_sha256': sha(header.with_name('pstdint.h'))})
    reference = f'#include "{header.as_posix()}"\n' + body.replace('TYPE', 'hde64s')
    rng = random.Random(0x64)
    samples = [bytes(37), b'\xFF' * 37, bytes(range(37))]
    samples += [rng.randbytes(37) for _ in range(128)]
    samples += [(1 << bit).to_bytes(37, 'little') for bit in range(37*8)]
    # x64 PDB declarations have no pointers; also validate their byte layout
    # under the i686 C ABI. This is not an assertion about an x86 hde PDB.
    for bits in [32, 64]:
        for opt in [0, 2]:
            a_source, b_source = reference, generated
            if bits == 32:
                a_source = a_source.replace('uint64_t a0', 'uint32_t a0')
                b_source = b_source.replace('uint64_t a0', 'uint32_t a0')
            emitted, entry = w.compile(b_source, bits, opt, f'hde-layout-generated-{bits}')
            source, source_entry = w.compile(a_source, bits, opt, f'hde-layout-source-header-{bits}')
            for i, data in enumerate(samples):
                expected = b''.join(int.from_bytes(data[offset:offset+width], 'little').to_bytes(8, 'little')
                                    for _, offset, width in fields)
                a = run(source, bits, source_entry, [DATA], data=data, ret_size=8)
                b = run(emitted, bits, entry, [DATA], data=data, ret_size=8)
                source_ok = 'data' in a and bytes.fromhex(a['data'])[0x100:0x100+len(expected)] == expected
                w.compare(f'hde-layout-{bits}/O{opt}', i, data.hex(), a, b, 37 if source_ok else -1)
            print(f'hde-layout-{bits}/O{opt}', len(w.results), 'failures', len(w.failures), flush=True)


def falsifiers(w):
    source = (w.root / 'fresh-append-x64/current.c').read_text(encoding='utf-8')
    current = re.search(r'\(\(struct \w+ \*\)\(s32\)\)->(\w+)', source)
    anchor, replacement = (current.group(0), 'a3->' + current.group(1)) if current else ('*(uint8_t *)(s32)', 'a3->opcode')
    mutated = source.replace(anchor, replacement)
    assert mutated != source, 'stale-cursor falsifier no longer matches; update witness explicitly'
    correct, addr = w.compile(source, 64, 2, 'falsifier-append-correct')
    wrong, wrong_addr = w.compile(mutated, 64, 2, 'falsifier-append-stale-cursor')
    args = [DATA, 8, 0, DATA + 0x800]
    opts = dict(data=b'hello\0', aux=b'A\0')
    a = run(correct, 64, addr, args, **opts)
    b = run(wrong, 64, wrong_addr, args, **opts)
    assert a != b and a.get('return') == 1 and b.get('return') == 7
    w.controls.append({'name': 'stale cursor', 'detected': True,
                       'correct_return': a['return'], 'mutated_return': b['return']})
    w.controls.append({'name': 'wrong source reference', 'detected': a['return'] != 2})


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    parser.add_argument('--previous', type=Path, required=True)
    args = parser.parse_args()
    os.environ['TEMP'] = os.environ['TMP'] = str(args.root / 'tmp')
    w = Witness(args.root)
    try:
        synthetic(w); layouts(w); real(w, args.previous); immutable_homes(w); linked_current_bases(w); hde_layout(w); falsifiers(w)
    finally:
        w.save()
    assert not w.failures, f'{len(w.failures)} semantic counterexamples; see witness-results.json'
