"""Check the compiled ABI and class sets, not just the Gradle option values."""
import argparse
import hashlib
import json
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path
from zipfile import ZipFile


def dex_classes(data):
    if not data.startswith(b"dex\n"):
        raise ValueError("Invalid DEX header")
    _, strings, _, types, *_ = struct.unpack_from("<12I", data, 56)
    count, classes = struct.unpack_from("<II", data, 96)
    for index in range(count):
        kind = struct.unpack_from("<I", data, classes + index * 32)[0]
        name = struct.unpack_from("<I", data, types + kind * 4)[0]
        start = struct.unpack_from("<I", data, strings + name * 4)[0]
        while data[start] & 0x80:  # ULEB128 UTF-16 size
            start += 1
        end = data.index(0, start + 1)
        yield data[start + 1:end]


def require(condition, explanation):
    if not condition:
        raise SystemExit(explanation)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("edition", choices=["full"])
    parser.add_argument("apk", type=Path)
    parser.add_argument("--aapt", required=True)
    parser.add_argument("--readelf", default="readelf")
    parser.add_argument("--release", action="store_true",
                        help="Check stable class names in an R8-minified release APK")
    parser.add_argument("--bundle", type=Path, default=Path("core/build/meowz/android-bundle"))
    parser.add_argument("--abis", nargs="+", default=["arm64-v8a"])
    args = parser.parse_args()
    package = "io.github.bryanheby.meowz"
    manifest = json.loads((args.bundle / "manifest.json").read_text())
    prefix = b"Lio/github/bryanheby/meowz/android/"
    with ZipFile(args.apk) as apk, tempfile.TemporaryDirectory() as directory:
        libraries = {
            name for name in apk.namelist()
            if name.endswith(("/libmeowz_android_ffi.so", "/libmeowz_ffi.so"))
        }
        expected = {
            f"lib/{abi}/{name}" for abi in args.abis
            for name in ("libmeowz_android_ffi.so", "libmeowz_ffi.so")
        }
        require(libraries == expected, f"Unexpected APK native libraries: {libraries}")
        require("assets/licenses/meowz/MeowZ.txt" in apk.namelist(), "Missing MeowZ notices")
        for abi in args.abis:
            adapter = Path(directory, f"adapter-{abi}.so")
            with apk.open(f"lib/{abi}/libmeowz_android_ffi.so") as source, adapter.open("wb") as target:
                shutil.copyfileobj(source, target)
            core = apk.read(f"lib/{abi}/libmeowz_ffi.so")
            require(hashlib.sha256(core).hexdigest() == manifest["libraries"][abi],
                    f"The APK has the wrong MeowZ release library for {abi}")
            elf = subprocess.check_output([args.readelf, "-W", "--dyn-syms", "-d", adapter], text=True)
            require("(NEEDED)" in elf and "[libmeowz_ffi.so]" in elf,
                    f"The Android adapter does not link the release core for {abi}")
            for name in ("MeowzAndroidCore_nativeStartTun2Socks", "ZeroTierNative_nativeApplyZeroTier",
                         "ZeroTierNative_nativeSetProxyForwarding", "ZeroTierNative_nativeInspectMoon",
                         "meowz_engine_create", "meowz_zerotier_api_v1"):
                require(name in elf, f"Missing Android adapter entry point for {abi}: {name}")
        classes = {
            name
            for file in apk.namelist()
            if file.startswith("classes") and file.endswith(".dex")
            for name in dex_classes(apk.read(file))
            if name.startswith(prefix)
        }
        for name in (b"core/ZeroTierNative;", b"repo/OverlaySettingsRepository;",
                     b"ui/nav/ZeroTierDestination;", b"ui/screens/zerotier/ZeroTierScreenKt;"):
            # R8 may inline or rename implementation classes. Full release still
            # has to expose JNI and the navigation destination. Lite must contain
            # none of the named ZeroTier classes in either build type.
            stable = {b"core/ZeroTierNative;", b"ui/nav/ZeroTierDestination;"}
            if not args.release or name in stable:
                require(prefix + name in classes, f"Missing Full DEX class: {name.decode()}")
    manifest = subprocess.check_output(
        [args.aapt, "dump", "xmltree", args.apk, "AndroidManifest.xml"], text=True)
    badging = subprocess.check_output([args.aapt, "dump", "badging", args.apk], text=True)
    require(f"package: name='{package}'" in badging, "Incorrect package ID")
    label = "meowz-android"
    require(f"application-label:'{label}'" in badging, "Incorrect application label")
    require(f'"{package}.files"' in manifest, "Incorrect FileProvider authority")
    require("launchable-activity: name='io.github.bryanheby.meowz.android.MainActivity'" in badging,
            "Missing launcher activity")
    for value in ('"clash"', '"clashmeta"', '"install-config"'):
        require(value in manifest, f"Missing shared subscription deep link: {value}")
    resources = subprocess.check_output([args.aapt, "dump", "resources", args.apk], text=True)
    for shared in ("perapp_show_system", "perapp_hide_system", "perapp_invert_visible"):
        require(f":string/{shared}:" in resources,
                f"Missing shared per-app menu string: {shared}")
    overlay_strings = set(re.findall(
        r":string/((?:zt_apps_|home_proxy_forwarding)[a-z_]*|tab_zerotier):", resources,
    ))
    expected = {
        "tab_zerotier", "zt_apps_title", "zt_apps_mode_all", "zt_apps_mode_allow",
        "zt_apps_mode_exclude", "zt_apps_scope",
        "zt_apps_none_allowed", "home_proxy_forwarding", "home_proxy_forwarding_scope",
        "home_proxy_forwarding_requires_zt", "home_proxy_forwarding_failed",
    }
    require(overlay_strings == expected, f"Incorrect ZeroTier string set: {overlay_strings}")
    print(f"{args.edition}: JNI, DEX, resources, release core, application ID, launcher and deep link verified")


if __name__ == "__main__":
    main()
