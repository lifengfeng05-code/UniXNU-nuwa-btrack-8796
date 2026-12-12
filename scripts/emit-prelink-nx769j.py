#!/usr/bin/env python3
"""Emit the nuwa prelink candidate, teaching the kit this kernelcache's Libm literal pools.

kits/XnuPrelink/emit_prelink.py decodes every word of a module's __TEXT_EXEC as a
possible PC-relative encoding and refuses when the target is outside the selected
modules, because it cannot tell a constant from an instruction. com.apple.kec.Libm
keeps its coefficient tables in __TEXT_EXEC, so a few of those words decode as
ADRP/BL and stop the planner.

The kit's MATH_LITERAL_POOLS catalogue belongs to the iPadOS 17.7.11 image, and the
nx769j port pinned the iOS 16.5 pools. Rather than pin another image's addresses,
this wrapper answers the planner one range at a time: when it reports an external
encoding at some address, the range around it is derived from the image itself and
pinned by sha256, then the inventory runs again.

A range is only accepted when it starts right after a `ret`, ends right before a
frame prologue (`stp x29,x30,[sp,#-N]!`, `mov x29,sp`) and contains neither, so no
function can hide inside it. The sha256 makes the entry exact: a 16-byte prefix
alone never excludes code.
"""
import hashlib
import importlib.util
import json
import re
import struct
import sys
from pathlib import Path

TREE = Path(__file__).resolve().parent.parent
RET = 0xd65f03c0
PROLOGUE_STP_MASK = 0xFFE07FFF
PROLOGUE_STP = 0xA9A07BFD
MOV_X29_SP = 0x910003fd
ERROR = re.compile(r'External PC-relative encoding at (0x[0-9a-fA-F]+)')


def locate_kit():
    for root in (TREE, TREE.parent, TREE.parent.parent):
        candidate = root / 'kits' / 'XnuPrelink' / 'emit_prelink.py'
        if candidate.is_file():
            return candidate.parent, candidate
    raise SystemExit('kits/XnuPrelink/emit_prelink.py not found from %s' % TREE)


def argument(argv, name):
    for index, item in enumerate(argv):
        if item == name and index + 1 < len(argv):
            return argv[index + 1]
        if item.startswith(name + '='):
            return item.split('=', 1)[1]
    return None


def derive_range(image, data, address):
    """The literal-pool range that contains `address`, or None when the rules do not hold."""
    for segment in image['segments']:
        if not (segment['va'] <= address < segment['va'] + segment['filesize']):
            continue
        blob = data[segment['fileoff']:segment['fileoff'] + segment['filesize']]
        offset = address - segment['va']
        # walk back to the ret that ended the preceding function
        start = offset
        while start >= 4:
            word, = struct.unpack_from('<I', blob, start - 4)
            if word == RET:
                break
            if word & PROLOGUE_STP_MASK == PROLOGUE_STP:
                return None
            start -= 4
        else:
            return None
        if start >= offset:
            return None
        # walk forward to the prologue that begins the next function
        cursor = start
        end = None
        while cursor + 8 <= len(blob):
            word, nxt = struct.unpack_from('<2I', blob, cursor)
            if word & PROLOGUE_STP_MASK == PROLOGUE_STP and nxt == MOV_X29_SP:
                end = cursor
                break
            if word == RET:
                return None
            cursor += 4
        if end is None or end - start < 16:
            return None
        prefix = blob[start:start + 16].hex()
        digest = hashlib.sha256(blob[start:end]).hexdigest()
        return (prefix, end - start, digest)
    return None


def main(argv):
    kit, emitter = locate_kit()
    args = argv[1:]
    kernelcache = argument(args, '--prelinked')
    output = argument(args, '--output')

    # emit_prelink imports native_prelink by plain name, so the kit directory has to be on
    # sys.path before it is loaded.
    sys.path.insert(0, str(kit))
    spec = importlib.util.spec_from_file_location('emit_prelink', emitter)
    module = importlib.util.module_from_spec(spec)
    sys.modules['emit_prelink'] = module
    spec.loader.exec_module(module)

    sys.path.insert(0, str(kit))
    import native_prelink as np

    report = {'kernelcache': kernelcache, 'pools': []}
    original_inventory = module.instruction_inventory

    def inventory(original_data, parent, modules):
        pools = list(module.MATH_LITERAL_POOLS)
        image = np.macho(original_data)
        for _ in range(32):
            module.MATH_LITERAL_POOLS = tuple(pools)
            try:
                result = original_inventory(original_data, parent, modules)
                return result
            except ValueError as error:
                match = ERROR.search(str(error))
                if match is None:
                    raise
                address = int(match.group(1), 16)
                entry = derive_range(image, original_data, address)
                if entry is None or entry in pools:
                    raise
                pools.append(entry)
                report['pools'].append({'at': hex(address), 'prefix': entry[0],
                                        'size': entry[1], 'sha256': entry[2]})
                print('libm pool derived around %#x: %d bytes' % (address, entry[1]))
        raise SystemExit('more than 32 literal pools reported; refusing to guess further')

    module.instruction_inventory = inventory
    report['sha256'] = hashlib.sha256(Path(kernelcache).read_bytes()).hexdigest() if kernelcache else None
    if output is not None:
        target = Path(output).with_suffix('.libm-pools.json')
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print('libm pools derived=%d' % len(report['pools']))

    sys.argv = [str(emitter)] + args
    module.main()
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))