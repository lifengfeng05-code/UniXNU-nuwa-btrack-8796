#!/usr/bin/env python3
"""Build libNuwaBootServices.a and wire it into the kernel link.

Device archive step (board.toml [kernel] archives, after component:SoftwareAES is gone).
cwd is the assembled tree. The XNU C++ compile record of the tree is reused so the archive
is built with exactly the kernel's flags; this script only stages the archive and adds an
idempotent force_load line to build-xnu-4k-baseline.sh.
"""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

MARKER = '# nuwa: boot services archive (build-nuwa-bootservices.py)'
BLOCK = (
    '  ' + MARKER + '\n'
    '  if [ -f "$ROOT/build/nuwa-bootservices/libNuwaBootServices.a" ]; then\n'
    '    NUWA_BOOT_ARCHIVE=$ROOT/build/nuwa-bootservices/libNuwaBootServices.a\n'
    '    KERNEL_EXTRA_ARCHIVES="$KERNEL_EXTRA_ARCHIVES -Wl,-force_load,$NUWA_BOOT_ARCHIVE"\n'
    '    KERNEL_ARCHIVE_DEPENDENCIES="${KERNEL_ARCHIVE_DEPENDENCIES:-} $NUWA_BOOT_ARCHIVE"\n'
    '  fi\n'
)
ANCHOR = 'KERNEL_ARCHIVE_DEPENDENCIES=$CRYPTO_ARCHIVE'


def wire(tree: Path) -> str:
    script = tree / 'scripts' / 'build-xnu-4k-baseline.sh'
    text = script.read_text()
    if MARKER in text:
        return 'already wired'
    lines = text.splitlines(keepends=True)
    for i, line in enumerate(lines):
        if ANCHOR in line:
            lines.insert(i + 1, BLOCK)
            script.write_text(''.join(lines))
            return f'wired after line {i + 1}'
    raise SystemExit('build-xnu-4k-baseline.sh: dependency anchor not found')


def compile_record(tree: Path) -> tuple:
    """A C++ kext compile command from this tree, used as the flag template."""
    for pattern in ('build/software-aes/compile-command.json',):
        p = tree / pattern
        if p.is_file():
            data = json.loads(p.read_text())
            if isinstance(data, list):
                return data, tree
            for key in ('arguments', 'command'):
                if isinstance(data.get(key), list):
                    return data[key], Path(data.get('directory', tree))
    records = sorted(tree.glob('build/xnu/ios-obj/*/bsd/DEVELOPMENT/bsd_init.o.json'))
    if not records:
        raise SystemExit('no compile record in the tree (bsd_init.o.json)')
    raw = records[0].read_text()
    data, _ = json.JSONDecoder().raw_decode(raw)
    c_args = data['arguments']
    # The kernel's own C record is the flag source; switch it to the C++ dialect the kext
    # objects use (the tree's C++ recipe adds these on top of the same defines and includes).
    out = []
    for a in c_args:
        if a == '-xc':
            out.append('-xc++')
        else:
            out.append(a)
    out += ['--driver-mode=g++', '-std=gnu++1z', '-fapple-kext', '-fno-rtti', '-fno-exceptions',
            '-fsized-deallocation', '-fc++-static-destructors=none']
    return out, Path(data.get('directory', tree))


def main() -> None:
    root = Path(os.environ.get('UNIXNU_DEVICE', '')).resolve()
    if not root.is_dir():
        raise SystemExit('UNIXNU_DEVICE is not set to the device repository')
    tree = Path.cwd().resolve()
    source = root / 'package' / 'nuwa-aes' / 'NuwaBootServices.cpp'
    if not source.is_file():
        raise SystemExit(f'{source}: source missing')
    dest = tree / 'build' / 'nuwa-bootservices'
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    args, cwd = compile_record(tree)
    object_path = dest / 'NuwaBootServices.o'
    # replace the template's source and output
    out = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == '-o' and i + 1 < len(args):
            out += ['-o', str(object_path)]
            i += 2
            continue
        if a.endswith(('.cpp', '.c')) and not a.startswith('-'):
            out.append(str(source))
            i += 1
            continue
        out.append(a)
        i += 1
    # meta_features.h arrives through '-include', so its directory must be on the include path.
    for meta in tree.rglob('meta_features.h'):
        out += ['-I', str(meta.parent)]
        break
    out += ['-I', str(source.parent)]
    print('== nuwa-bootservices: compiling ' + str(source))
    # The kernel headers gained fields after the record was taken; the kernel build itself
    # suppresses this warning, so a device-built archive has to as well (-Werror otherwise).
    out += ['-Wno-missing-designated-field-initializers']
    subprocess.run(out, check=True, cwd=cwd)
    if not object_path.is_file():
        raise SystemExit('compile produced no object')
    ar = shutil.which('llvm-ar') or shutil.which('ar')
    if not ar:
        raise SystemExit('llvm-ar/ar not found on PATH')
    archive = dest / 'libNuwaBootServices.a'
    subprocess.run([ar, 'rcs', str(archive), str(object_path)], check=True)
    print('== nuwa-bootservices: ' + str(archive))
    print('== nuwa-bootservices: link ' + wire(tree))


if __name__ == '__main__':
    main()