use std::{env, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-env-changed=MEOWZ_FFI_BUNDLE");
    let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("Cargo manifest directory"));
    let bundle = env::var_os("MEOWZ_FFI_BUNDLE")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("../../../../build/meowz/android-bundle"));
    let header = bundle.join("include").join("meowz_zerotier.h");
    let mut bindings = bindgen::Builder::default()
        .header(header.to_str().expect("UTF-8 header path"))
        .allowlist_function("meowz_.*")
        .allowlist_type("meowz_.*")
        .allowlist_var("MEOWZ_.*")
        .prepend_enum_name(false)
        .layout_tests(false)
        .derive_default(true)
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()));

    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("android") {
        println!("cargo:rerun-if-env-changed=ANDROID_NDK_HOME");
        let ndk = PathBuf::from(env::var_os("ANDROID_NDK_HOME").expect("Gradle Android NDK"));
        let prebuilt = ndk.join("toolchains/llvm/prebuilt");
        let toolchain = prebuilt
            .read_dir()
            .expect("Android NDK LLVM toolchain")
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .find(|path| path.join("sysroot").is_dir())
            .expect("Android NDK sysroot");
        bindings = bindings.clang_arg(format!("--sysroot={}", toolchain.join("sysroot").display()));

        let abi = match env::var("TARGET").expect("Cargo target").as_str() {
            "aarch64-linux-android" => "arm64-v8a",
            "armv7-linux-androideabi" => "armeabi-v7a",
            "x86_64-linux-android" => "x86_64",
            "i686-linux-android" => "x86",
            target => panic!("Unsupported Android Rust target {target}"),
        };
        let libraries = bundle.join("jniLibs").join(abi);
        println!(
            "cargo:rerun-if-changed={}",
            libraries.join("libmeowz_ffi.so").display()
        );
        println!("cargo:rustc-link-search=native={}", libraries.display());
        println!("cargo:rustc-link-lib=dylib=meowz_ffi");
    }
    bindings
        .generate()
        .expect("Generate Rust bindings from the verified MeowZ release headers")
        .write_to_file(PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("meowz_ffi.rs"))
        .expect("Write MeowZ bindings");
}
