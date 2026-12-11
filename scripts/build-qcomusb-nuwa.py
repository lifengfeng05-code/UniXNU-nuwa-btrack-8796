#!/usr/bin/env python3
"""Build libQcomXnuUsbDebug.a for nuwa and wire it into the kernel link.

Device archive step (board.toml [kernel] archives). cwd is the assembled tree. The module
(package/qcomusb, from Lux12138/nabu-usb-cdc@627c83a module/, MIT) builds itself with the
XNU tree's own pe_kprintf compile record, so the archive uses exactly the flags the kernel
was built with. This script only stages the archive under build/qcom-usb-debug/ and adds an
idempotent force_load line to the tree's copy of build-xnu-4k-baseline.sh.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

MARKER = '# nuwa: USB CDC-ACM debug archive (build-qcomusb-nuwa.py)'
BLOCK = (
    '  ' + MARKER + '\n'
    '  if [ -f "$ROOT/build/qcom-usb-debug/libQcomXnuUsbDebug.a" ]; then\n'
    '    QCOM_USB_DEBUG_ARCHIVE=$ROOT/build/qcom-usb-debug/libQcomXnuUsbDebug.a\n'
    '    KERNEL_EXTRA_ARCHIVES="$KERNEL_EXTRA_ARCHIVES -Wl,-force_load,$QCOM_USB_DEBUG_ARCHIVE"\n'
    '    KERNEL_ARCHIVE_DEPENDENCIES="${KERNEL_ARCHIVE_DEPENDENCIES:-} $QCOM_USB_DEBUG_ARCHIVE"\n'
    '  fi\n'
)
# The dependency list is initialised by this line; injecting after it avoids `set -u`.
ANCHOR = 'KERNEL_ARCHIVE_DEPENDENCIES=$CRYPTO_ARCHIVE'


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def wire_link_script(tree: Path) -> str:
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
    raise SystemExit('build-xnu-4k-baseline.sh: KERNEL_ARCHIVE_DEPENDENCIES anchor not found')


def main() -> None:
    root = Path(os.environ.get('UNIXNU_DEVICE', '')).resolve()
    if not root.is_dir():
        raise SystemExit('UNIXNU_DEVICE is not set to the device repository')
    tree = Path.cwd().resolve()
    module = root / 'package' / 'qcomusb'
    if not (module / 'scripts' / 'build.py').is_file():
        raise SystemExit(f'{module}: module sources missing')
    records = sorted(tree.glob('build/xnu/ios-obj/*/pexpert/DEVELOPMENT/pe_kprintf.o.json'))
    if not records:
        raise SystemExit('no pe_kprintf compile record under build/xnu/ios-obj')
    record = records[0]
    dest = tree / 'build' / 'qcom-usb-debug'
    # The module requires a non-existing output directory under tmp/ or .cache/.
    staging = tree / '.cache' / 'qcom-usb-debug-build'
    if staging.exists():
        shutil.rmtree(staging)
    ar = shutil.which('llvm-ar') or shutil.which('ar')
    nm = shutil.which('llvm-nm') or shutil.which('nm')
    if not ar or not nm:
        raise SystemExit('llvm-ar/llvm-nm not found on PATH')
    cmd = [sys.executable, '-B', str(module / 'scripts' / 'build.py'),
           '--compile-record', str(record), '--soc', 'soc/Sm8550.h',
           '--output', str(staging), '--ar', ar, '--nm', nm]
    print('== qcom-usb-debug: ' + ' '.join(cmd[1:]))
    subprocess.run(cmd, check=True)
    archive = staging / 'libQcomXnuUsbDebug.a'
    if not archive.is_file():
        raise SystemExit('module build produced no archive')
    if dest.exists():
        shutil.rmtree(dest)
    shutil.move(str(staging), str(dest))
    data = json.loads((dest / 'build-report.json').read_text())
    if data.get('archive_sha256') != sha(dest / 'libQcomXnuUsbDebug.a'):
        raise SystemExit('archive hash does not match its report')
    print('== qcom-usb-debug: ' + str(dest / 'libQcomXnuUsbDebug.a') +
          f" sha256 {data['archive_sha256']} soc {data.get('soc', 'soc/Sm8550.h')}")
    print('== qcom-usb-debug: link ' + wire_link_script(tree))


if __name__ == '__main__':
    main()