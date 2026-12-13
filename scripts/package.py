"""Package standalone desktop builds. Uses only Python's standard library."""
from pathlib import Path
import argparse
import hashlib
import platform
import plistlib
import re
import shutil
import stat
import struct
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]

def source_version(root):
    match = re.search(r'\bVersion\s*=\s*"(\d+\.\d+\.\d+)"', (root / 'server.go').read_text(encoding='utf-8'))
    if not match:
        raise ValueError('Cannot read release version from server.go')
    return match.group(1)


def validate_binary(binary, target, arch):
    with binary.open('rb') as stream:
        header = stream.read(64)
        if target == 'windows':
            if len(header) < 64 or header[:2] != b'MZ':
                raise ValueError('Expected a Windows PE executable')
            stream.seek(struct.unpack_from('<I', header, 0x3C)[0])
            pe = stream.read(6)
            if len(pe) != 6 or pe[:4] != b'PE\0\0':
                raise ValueError('Invalid Windows PE header')
            machine = struct.unpack_from('<H', pe, 4)[0]
            expected = {'x64': 0x8664, 'arm64': 0xAA64}[arch]
        else:
            if len(header) < 8 or struct.unpack_from('<I', header)[0] != 0xFEEDFACF:
                raise ValueError('Expected a 64-bit macOS Mach-O executable')
            machine = struct.unpack_from('<I', header, 4)[0]
            expected = {'x64': 0x01000007, 'arm64': 0x0100000C}[arch]
        if machine != expected:
            raise ValueError(f'Binary architecture does not match {target}-{arch}')


def make_bundle(binary, launcher_binary, bundle, version, sign):
    macos = bundle / 'Contents/MacOS'
    resources = bundle / 'Contents/Resources'
    macos.mkdir(parents=True)
    resources.mkdir()
    engine = macos / 'FastikDrop-engine'
    shutil.copyfile(binary, engine)
    engine.chmod(0o755)
    launcher = macos / 'FastikDrop'
    shutil.copyfile(launcher_binary, launcher)
    launcher.chmod(0o755)
    info = {
        'CFBundleName': 'FastikDrop',
        'CFBundleDisplayName': 'FastikDrop',
        'CFBundleExecutable': 'FastikDrop',
        'CFBundleIdentifier': 'io.github.iluvcashnhash.fastikdrop',
        'CFBundleInfoDictionaryVersion': '6.0',
        'CFBundlePackageType': 'APPL',
        'CFBundleShortVersionString': version,
        'CFBundleVersion': version,
        'LSMinimumSystemVersion': '13.0',
        'LSApplicationCategoryType': 'public.app-category.utilities',
        'LSUIElement': True,
        'NSHighResolutionCapable': True,
        'NSLocalNetworkUsageDescription': 'FastikDrop принимает файлы с вашего iPhone по локальной сети.',
        'NSDownloadsFolderUsageDescription': 'FastikDrop сохраняет переданные файлы в выбранную папку.',
    }
    icon = ROOT / 'assets/FastikDrop.icns'
    if icon.exists():
        shutil.copyfile(icon, resources / icon.name)
        info['CFBundleIconFile'] = 'FastikDrop.icns'
    (bundle / 'Contents/Info.plist').write_bytes(plistlib.dumps(info, sort_keys=True))
    (bundle / 'Contents/PkgInfo').write_bytes(b'APPL????')
    if sign:
        for target in (engine, launcher, bundle):
            subprocess.run(['codesign', '--force', '--sign', '-', '--timestamp=none', str(target)], check=True)
        subprocess.run(['codesign', '--verify', '--deep', '--strict', str(bundle)], check=True)


def zip_tree(source, target):
    # Stable timestamps and explicit Unix permissions survive ZIP extraction on Mac.
    with zipfile.ZipFile(target, 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for path in sorted(source.rglob('*')):
            if path.is_symlink():
                raise ValueError('Release staging must not contain symlinks')
            if not path.is_file():
                continue
            name = path.relative_to(source.parent).as_posix()
            app_executable = (path.parent.name == 'MacOS' and path.parent.parent.name == 'Contents'
                              and path.name in {'FastikDrop', 'FastikDrop-engine'})
            mode = 0o755 if app_executable or path.stat().st_mode & stat.S_IXUSR else 0o644
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | mode) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, path.read_bytes(), compresslevel=9)


def package_release(root, target, arch, version, sign=True):
    filename = 'FastikDrop.exe' if target == 'windows' else 'FastikDrop'
    binary = root / 'build' / f'{target}-{arch}' / filename
    validate_binary(binary, target, arch)
    launcher_binary = binary.with_name('FastikDrop-launcher')
    if target == 'macos':
        validate_binary(launcher_binary, target, arch)
    output = root / 'dist'
    output.mkdir(exist_ok=True)
    os_label = 'Windows' if target == 'windows' else 'macOS'
    archive = output / f'FastikDrop-{version}-{os_label}-{arch}.zip'
    with tempfile.TemporaryDirectory(prefix='fastikdrop-package-') as temp:
        stage = Path(temp) / 'FastikDrop'
        stage.mkdir()
        for name in ('START-HERE.html', 'README.md', 'LICENSE'):
            shutil.copyfile(root / name, stage / name)
        shutil.copyfile(root / 'vendor/github.com/skip2/go-qrcode/LICENSE', stage / 'THIRD-PARTY-LICENSE.txt')
        if target == 'windows':
            shutil.copyfile(binary, stage / filename)
        else:
            make_bundle(binary, launcher_binary, stage / 'FastikDrop.app', version, sign and platform.system() == 'Darwin')
        lines = []
        for path in sorted(stage.rglob('*')):
            if path.is_file():
                lines.append(hashlib.sha256(path.read_bytes()).hexdigest() + '  ' + path.relative_to(stage).as_posix())
        (stage / 'SHA256.txt').write_text('\n'.join(lines) + '\n', encoding='utf-8', newline='\n')
        zip_tree(stage, archive)
    return archive


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--os', choices=('windows', 'macos', 'all'), default='all')
    parser.add_argument('--arch', choices=('x64', 'arm64', 'all'), default='all')
    parser.add_argument('--version', help='Must equal Version in server.go')
    parser.add_argument('--no-sign', action='store_true', help='Skip local ad-hoc macOS signing (test fixtures only)')
    args = parser.parse_args()
    version = source_version(ROOT)
    if args.version and args.version != version:
        parser.error('Requested version does not match Version in server.go')
    targets = ('windows', 'macos') if args.os == 'all' else (args.os,)
    arches = ('x64', 'arm64') if args.arch == 'all' else (args.arch,)
    archives = [package_release(ROOT, target, arch, version, not args.no_sign)
                for target in targets for arch in arches]
    for path in archives:
        print(path.name, path.stat().st_size)
    if args.os == 'all' and args.arch == 'all':
        (ROOT / 'dist/SHA256SUMS.txt').write_text(''.join(
            hashlib.sha256(path.read_bytes()).hexdigest() + '  ' + path.name + '\n' for path in archives),
            encoding='utf-8', newline='\n')


if __name__ == '__main__':
    main()
