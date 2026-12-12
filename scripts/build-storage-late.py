#!/usr/bin/env python3
"""Make the storage drivers' class registration late, the way the official boards do.

The block drivers are built by build-arm-driver.py, so OSDefineMetaClassAndStructors puts
their metaclass registration into __DATA,__mod_init_func. The loader then runs it from
OSRuntimeCallStructorsInSection during InitIOKit -- before the prelinked kexts it binds to
are admitted -- and the boot panics in OSMetaClass::postModLoad.

The official device records describe the fix and the exact transform (sheng's
build-gop-legacy-display.py, venus TOUCH-015-FIX.md):

    llvm-objcopy --remove-section=__DATA,__mod_init_func \
                 --globalize-symbol=__GLOBAL__sub_I_<source>.cpp <obj> <obj>.late.o

so the initializer leaves the auto-run section, stays callable, and the board probe runs it
after prelinked kexts are up. This script applies the same transform to NativeUfs.o and
NativeRamBlock.o inside their archives, rebuilds the archives in place, emits
storage-late-init.cpp (which calls both initializers in order) and force-loads it.
"""
import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

MARKER = '# nuwa: storage late initializers (build-storage-late.py)'
BLOCK = (
    '  ' + MARKER + '\n'
    '  if [ -f "$ROOT/build/storage-late/libStorageLateInit.a" ]; then\n'
    '    NUWA_STORAGE_LATE=$ROOT/build/storage-late/libStorageLateInit.a\n'
    '    KERNEL_EXTRA_ARCHIVES="$KERNEL_EXTRA_ARCHIVES -Wl,-force_load,$NUWA_STORAGE_LATE"\n'
    '    KERNEL_ARCHIVE_DEPENDENCIES="${KERNEL_ARCHIVE_DEPENDENCIES:-} $NUWA_STORAGE_LATE"\n'
    '  fi\n'
)
ANCHOR = 'KERNEL_ARCHIVE_DEPENDENCIES=$CRYPTO_ARCHIVE'

# archive -> (member, source name used for the initializer symbol)
TARGETS = (
    ('build/sheng-ufs/libShengUfs.a', 'NativeUfs.o', 'NativeUfs.cpp'),
    ('build/ram-block/libNativeRamBlock.a', 'NativeRamBlock.o', 'NativeRamBlock.cpp'),
    ('build/ram-block/libRamBlock.a', 'NativeRamBlock.o', 'NativeRamBlock.cpp'),
)


def run(command, **kwargs):
    return subprocess.check_output([str(v) for v in command], timeout=300, **kwargs)


def load_late(root: Path):
    spec_path = root / 'scripts' / 'build-nuwa-platform-power.py'
    if not spec_path.is_file():
        raise SystemExit(f'{spec_path}: late transformer missing')
    import importlib.util
    # build-nuwa-platform-power.py imports native_prelink by plain name from the kit.
    kit = root.parent / 'UniXNU' / 'kits' / 'XnuPrelink'
    for candidate in (root / 'kits' / 'XnuPrelink', kit, Path.cwd() / 'kits' / 'XnuPrelink'):
        if (candidate / 'native_prelink.py').is_file():
            sys.path.insert(0, str(candidate))
            break
    spec = importlib.util.spec_from_file_location('nuwa_late', spec_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def wire(tree: Path) -> str:
    script = tree / 'scripts' / 'build-xnu-4k-baseline.sh'
    text = script.read_text()
    if MARKER in text:
        return 'already wired'
    lines = text.splitlines(keepends=True)
    for index, line in enumerate(lines):
        if ANCHOR in line:
            lines.insert(index + 1, BLOCK)
            script.write_text(''.join(lines))
            return f'wired after line {index + 1}'
    raise SystemExit('build-xnu-4k-baseline.sh: dependency anchor not found')


def main() -> None:
    root = Path(os.environ.get('UNIXNU_DEVICE', '')).resolve()
    if not root.is_dir():
        raise SystemExit('UNIXNU_DEVICE is not set to the device repository')
    tree = Path.cwd().resolve()
    late = load_late(root)
    # The component archives are produced by build-arm-driver.py with `xcrun ar`, so on macOS the
    # member replacement has to use the same archiver: Apple's ld rejects a member that llvm-ar
    # appended to a cctools archive (and the reverse) with "archive member '/' not a macho file".
    # Elsewhere the producer used the local ar, so the local ar is right there too.
    if platform.system() == 'Darwin' and shutil.which('xcrun'):
        ar = [shutil.which('xcrun'), 'ar']
    else:
        found = shutil.which('llvm-ar') or shutil.which('ar')
        if not found:
            raise SystemExit('no archiver found (xcrun/llvm-ar/ar)')
        ar = [found]

    def ar_run(*args, cwd=None):
        subprocess.run(ar + [str(a) for a in args], cwd=cwd, check=True)

    work = tree / 'build' / 'storage-late'
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    scratch = work / 'scratch'
    scratch.mkdir()

    inits = []
    for archive_rel, member, source in TARGETS:
        archive_path = tree / archive_rel
        if not archive_path.is_file():
            print(f'== storage-late: {archive_rel} not built, skipped')
            continue
        run([ar, 'x', archive.name], cwd=scratch) if False else None
        # extract just this member
        ar_run('x', archive_path, member, cwd=scratch)
        obj = scratch / member
        if not obj.is_file():
            print(f'== storage-late: {member} not in {archive_rel}, skipped')
            continue
        init_name = f'__GLOBAL__sub_I_{source}'
        late_obj = work / f'{obj.stem}.late.o'
        late.late_transform(obj, late_obj, init_name)
        # verify_late's partition assertion is written for the display object; check the two
        # properties that matter here directly: the initializer is external, and the automatic
        # section is empty so the loader cannot run it during InitIOKit.
        nm = subprocess.run([shutil.which('llvm-nm') or 'nm', str(late_obj)],
                            capture_output=True, text=True).stdout
        line = next((entry for entry in nm.splitlines() if init_name in entry), '')
        if not line or line.split()[1] not in ('T', 'S', 'D'):
            raise SystemExit(f'{late_obj.name}: initializer not external after transform ({line!r})')
        sections = subprocess.run([shutil.which('llvm-objdump') or 'objdump', '-h', str(late_obj)],
                                  capture_output=True, text=True).stdout
        for entry in sections.splitlines():
            if '__mod_init_func' in entry:
                size = entry.split()[2]
                if int(size, 16) != 0:
                    raise SystemExit(f'{late_obj.name}: __mod_init_func is not empty ({size})')
                break
        # Replace the member: 'r' alone would append the late object next to the original and
        # every class symbol would be duplicated at link time.
        #
        # Both commands run with the working directory set to where the object lives and pass a
        # bare file name: llvm-ar on macOS stores the argument verbatim, so an absolute path
        # becomes an archive member named "/…" and ld rejects it ("archive member '/' not a
        # macho file"). GNU ar on Linux strips the directory, which is why this only failed on
        # the macOS runner.
        ar_run('d', archive_path, member, cwd=late_obj.parent)
        ar_run('r', archive_path, late_obj.name, cwd=late_obj.parent)
        print(f'== storage-late: {archive_rel}:{member} -> {late_obj.name} (init {init_name})')
        inits.append((init_name, obj.stem))

    if not inits:
        print('== storage-late: no storage driver archives present; nothing to do')
        wire(tree)
        return

    lines = ['/* Generated by build-storage-late.py. The driver class registration left',
             ' * __mod_init_func (the loader would run it during InitIOKit and OSMetaClass::postModLoad',
             ' * panics before the prelinked kexts are admitted) and runs from the board probe instead.',
             ' *',
             ' * The bootstrap kernel link happens before the component archives exist, so these are',
             ' * weak definitions here: the bootstrap pass links against them, and the strong',
             ' * definitions inside libShengUfs.a / libRamBlock.a replace them in the final link. */']
    for init_name, _ in inits:
        ident = init_name.replace(".", "_")
        lines.append(f'extern "C" void {ident}(void) __asm__("{init_name}");')
        lines.append(f'__attribute__((weak)) void {ident}(void) {{ }}')
    lines.append('extern "C" void nuwa_storage_classes_init(void)')
    lines.append('{')
    for init_name, _ in inits:
        ident = init_name.replace(".", "_")
        lines.append(f'\t{ident}();')
    lines.append('}')
    source_file = work / 'storage-late-init.cpp'
    source_file.write_text('\n'.join(lines) + '\n')

    record = sorted(tree.glob('build/xnu/ios-obj/*/bsd/DEVELOPMENT/bsd_init.o.json'))
    if not record:
        raise SystemExit('no bsd_init.o.json compile record for the C++ compile')
    data, _ = json.JSONDecoder().raw_decode(record[0].read_text())
    args = []
    for value in data['arguments']:
        if value == '-xc':
            args.append('-xc++')
        else:
            args.append(value)
    args += ['--driver-mode=g++', '-std=gnu++1z', '-fapple-kext', '-fno-rtti', '-fno-exceptions',
             '-fc++-static-destructors=none']
    out = []
    index = 0
    object_path = work / 'storage-late-init.o'
    while index < len(args):
        value = args[index]
        if value == '-o' and index + 1 < len(args):
            out += ['-o', str(object_path)]
            index += 2
            continue
        if value.endswith(('.c', '.cpp')) and not value.startswith('-'):
            out.append(str(source_file))
            index += 1
            continue
        out.append(value)
        index += 1
    for meta in tree.rglob('meta_features.h'):
        out += ['-I', str(meta.parent)]
        break
    # The kernel headers gained fields after the record was taken; the kernel build itself
    # suppresses this warning, so a device-built archive has to as well (-Werror otherwise).
    out += ['-Wno-missing-designated-field-initializers']
    subprocess.run(out, check=True, cwd=Path(data['directory']))
    archive = work / 'libStorageLateInit.a'
    ar_run('rcs', archive, object_path.name, cwd=object_path.parent)
    print('== storage-late: ' + str(archive))
    print('== storage-late: link ' + wire(tree))


if __name__ == '__main__':
    main()