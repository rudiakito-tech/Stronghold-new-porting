"""Package the three ARM64 game editions into an APK (no Gradle) and optionally install it.

    python tools/build_apk.py [--install] [--serial SERIAL]
The libraries come from tools/build_android.py --shared --edition extreme/classic/stronghold;
game data, PE images and separate profiles live under /sdcard/Stronghold.
"""
import argparse
import getpass
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile

import android_native_payload
import common_code

ROOT = Path(__file__).resolve().parents[1]
SDK = Path(os.environ.get("ANDROID_SDK") or os.environ.get("ANDROID_HOME") or
           os.environ.get("ANDROID_SDK_ROOT") or Path.home() / "AppData/Local/Android/Sdk")
TOOLS = SDK / "build-tools/37.0.0"
ANDROID_JAR = SDK / "platforms/android-37.2/android.jar"
JAVA_HOME = Path(os.environ.get("JAVA_HOME", ""))
# Parallel workstreams package into their own directories (see build_android.py).
OUT = ROOT / os.environ.get("STRONGHOLD_APK_DIR", "build/android-game")
ADB = SDK / "platform-tools/adb.exe"


def run(*args, **kwargs):
    result = subprocess.run([str(a) for a in args], capture_output=True, text=True, errors="replace", **kwargs)
    if result.returncode:
        print(result.stdout[-3000:], result.stderr[-3000:])
        raise SystemExit(f"{Path(str(args[0])).name} failed ({result.returncode})")
    return result


def sign_apk(signer, keystore, apk, aligned):
    if not keystore.is_file():
        raise SystemExit(f"Release keystore not found: {keystore}; create it before packaging")
    store_password = getpass.getpass("Release keystore password: ")
    if not store_password:
        raise SystemExit("Release keystore password cannot be empty")
    key_password = getpass.getpass("Release key password (press Enter if same as keystore): ")
    key_password = key_password or store_password

    with tempfile.TemporaryDirectory(prefix="apk-signing-", dir=keystore.parent) as temporary:
        temporary = Path(temporary)
        store_file = temporary / "keystore-password"
        key_file = temporary / "key-password"
        for path, password in ((store_file, store_password), (key_file, key_password)):
            path.write_text(password, encoding="utf-8")
            path.chmod(0o600)
        run(signer, "sign", "--ks", keystore, "--ks-pass", f"file:{store_file}",
            "--key-pass", f"file:{key_file}", "--out", apk, aligned)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--install", action="store_true")
    parser.add_argument("--serial", default=os.environ.get("ANDROID_SERIAL") or os.environ.get("VOID_SERIAL"))
    parser.add_argument("--skip-native", action="store_true")
    parser.add_argument("--global-regs", action="store_true", help="build_android.py upstream mode (see there)")
    parser.add_argument("--volatile-memory", action="store_true", help="build_android.py upstream mode (see there)")
    args = parser.parse_args()
    if not os.environ.get("JAVA_HOME"):
        parser.error("set JAVA_HOME to a JDK installation")
    for tool in (TOOLS / "aapt2.exe", TOOLS / "d8.bat", TOOLS / "zipalign.exe",
                 TOOLS / "apksigner.bat", ANDROID_JAR, JAVA_HOME / "bin/javac.exe"):
        if not tool.is_file():
            parser.error(f"missing build tool: {tool}; check ANDROID_HOME and JAVA_HOME")
    modes = [(flag, name) for flag, name, on in (("--global-regs", "globalregs", args.global_regs),
                                                 ("--volatile-memory", "volatilemem", args.volatile_memory)) if on]
    if not args.skip_native:
        for edition in ("extreme", "classic", "stronghold"):
            subprocess.run([sys.executable, str(ROOT / "tools/build_android.py"), "--shared", "--jobs", "12",
                            "--edition", edition, *(flag for flag, _ in modes)], check=True)
    base = os.environ.get("STRONGHOLD_BUILD_DIR", "build/arm64")
    native = ROOT / (base + "-" + "-".join(name for _, name in modes) if modes else base)
    libraries = [native / name for name in android_native_payload.GAMES]
    for library in libraries:
        if not library.is_file():
            raise SystemExit(f"{library}: build all three editions before packaging")
    shared = native / common_code.LIBRARY
    try:
        linked = common_code.verify_link_records(shared, [item for item in libraries if item != shared],
                                                 android_native_payload.sha)
    except ValueError as failure:
        raise SystemExit(str(failure)) from failure
    installer = ROOT / 'build/gog-android/libinnoextract.so'
    if not installer.is_file():
        raise SystemExit('Build the GOG reader first: python tools/build_innoextract.py --fetch')
    subprocess.run([sys.executable, str(ROOT / 'tools/build_innoextract.py')], check=True)
    unpacker = installer.with_name(android_native_payload.UNPACKER)
    import prepare_compat
    prepare_compat.prepare(ROOT / 'build/gog-locales')
    import ucp
    ucp.checkout()
    ucp.update_catalog_metadata()
    if OUT.exists():
        OUT.resolve().relative_to(ROOT.resolve())
        shutil.rmtree(OUT)
    (OUT / "classes").mkdir(parents=True)
    (OUT / "dex").mkdir()
    import build_android
    native_entries, native_report = android_native_payload.prepare(
        [*libraries, installer, unpacker], build_android.TOOLCHAIN / 'bin', OUT / 'native')
    if any(native_report[name]['source_sha256'] != fingerprint for name, fingerprint in linked.items()):
        raise SystemExit('Native libraries changed during packaging; retry with a complete build')
    run(TOOLS / "aapt2.exe", "compile", "--dir", ROOT / "android/app/res", "-o", OUT / "resources.zip")
    run(TOOLS / "aapt2.exe", "link", "-I", ANDROID_JAR, "--manifest", ROOT / "android/app/AndroidManifest.xml",
        "-o", OUT / "base.apk", OUT / "resources.zip")
    # android/shared holds unchanged classes of the shared launcher base (FPS overlay, game-mode tip, MD5 check);
    # android/app/src/port/launcher gives them what they need from the base (tests/test_shared_launcher.py).
    sources = sorted((ROOT / "android/app/src").rglob("*.java")) + sorted((ROOT / "android/shared").rglob("*.java"))
    run(JAVA_HOME / "bin/javac.exe", "--release", "8", "-cp", ANDROID_JAR, "-d", OUT / "classes", *sources)
    classes = sorted((OUT / "classes").rglob("*.class"))
    with zipfile.ZipFile(OUT / "classes.jar", "w") as jar:
        for item in classes:
            jar.write(item, item.relative_to(OUT / "classes").as_posix())
    run(TOOLS / "d8.bat", "--lib", ANDROID_JAR, "--min-api", "26", "--output", OUT / "dex", OUT / "classes.jar", shell=False)
    unsigned = OUT / "unsigned.apk"
    shutil.copy(OUT / "base.apk", unsigned)
    with zipfile.ZipFile(unsigned, "a", zipfile.ZIP_DEFLATED, compresslevel=9) as apk:
        apk.write(OUT / "dex/classes.dex", "classes.dex")
        for name, (source, method) in native_entries.items():
            apk.write(source, name, compress_type=method)
        for patch in sorted((ROOT / 'generated/compatibility').glob('*.delta')):
            apk.write(patch, 'assets/compatibility/' + patch.name)
        apk.write(ROOT / 'generated/ucp/catalog.json', 'assets/ucp/catalog.json')
        apk.write(ROOT / 'THIRD_PARTY_NOTICES.md', 'assets/licenses/THIRD_PARTY_NOTICES.md')
        apk.write(ROOT / 'LICENSE', 'assets/licenses/GPL-3.0.txt')
        for notice in sorted((ROOT / 'android/licenses').glob('*.txt')):
            apk.write(notice, 'assets/licenses/' + notice.name)
        firebase_config = ROOT / "android/app/google-services.json"
        if firebase_config.is_file():
            apk.write(firebase_config, "assets/google-services.json")
    aligned = OUT / "aligned.apk"
    run(TOOLS / "zipalign.exe", "-f", "-p", "4", unsigned, aligned)
    keystore = ROOT / "build/android/stronghold-release.jks"
    apk = OUT / "stronghold-crusader.apk"
    sign_apk(TOOLS / "apksigner.bat", keystore, apk, aligned)
    run(TOOLS / 'apksigner.bat', 'verify', '--verbose', apk)
    run(TOOLS / 'zipalign.exe', '-c', '-P', '16', '4', apk)
    with zipfile.ZipFile(apk) as archive:
        verification = android_native_payload.verify_payload(archive, native_report, OUT / 'verified-native')
    (OUT / 'native-packaging.json').write_text(json.dumps(dict(libraries=native_report, verification=verification,
        apk_bytes=apk.stat().st_size, apk_sha256=android_native_payload.sha(apk)), indent=2) + '\n')
    print(f"APK: {apk} ({apk.stat().st_size / 1e6:.1f} MB)")
    if args.install:
        run(ADB, *(["-s", args.serial] if args.serial else []), "install", "-r", "-g", apk)
        print("installed")


if __name__ == "__main__":
    main()
