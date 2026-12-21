use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn output(program: &Path, args: &[&str]) -> String {
    let result = Command::new(program)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("{}: {e}", program.display()));
    assert!(
        result.status.success(),
        "{}: {}",
        program.display(),
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout).unwrap().trim().to_owned()
}

fn llvm_config() -> PathBuf {
    if let Some(dir) = env::var_os("LLVM_DIR") {
        let dir = PathBuf::from(dir).canonicalize().expect("invalid LLVM_DIR");
        return dir
            .ancestors()
            .map(|root| root.join("bin/llvm-config"))
            .find(|p| p.is_file())
            .expect("no bin/llvm-config under the LLVM prefix");
    }
    // Some distributions leave an older version as the unversioned default.
    let default = PathBuf::from("llvm-config");
    if let Ok(v) = Command::new(&default).arg("--version").output() {
        if String::from_utf8_lossy(&v.stdout)
            .split('.')
            .next()
            .and_then(|v| v.parse::<u32>().ok())
            .is_some_and(|v| v >= 15)
        {
            return default;
        }
    }
    env::split_paths(&env::var_os("PATH").unwrap_or_default())
        .filter_map(|dir| dir.read_dir().ok())
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let version = entry
                .file_name()
                .to_str()?
                .strip_prefix("llvm-config-")?
                .parse::<u32>()
                .ok()?;
            (version >= 15).then(|| (version, entry.path()))
        })
        .max()
        .expect("set LLVM_DIR to an LLVM 15+ installation")
        .1
}

fn build_native(config: &Path) -> PathBuf {
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let build = out.join("build");
    // The native project writes its archive one level above the build directory.
    let status = Command::new("cmake")
        .args(["-S", ".", "-B"])
        .arg(&build)
        .arg(format!("-DLLVM_DIR={}", output(config, &["--cmakedir"])))
        .args([
            "-DCMAKE_BUILD_TYPE=Release",
            "-DCMAKE_POSITION_INDEPENDENT_CODE=ON",
            "-DBUILD_SHARED_LIBS=OFF",
            "-DFETCHCONTENT_TRY_FIND_PACKAGE_MODE=ALWAYS",
            "-DFETCHCONTENT_FULLY_DISCONNECTED=ON",
        ])
        .status()
        .expect("failed to configure llvmbpf");
    assert!(
        status.success(),
        "install the native development packages or set LLVMBPF_LIB_DIR"
    );
    let status = Command::new("cmake")
        .arg("--build")
        .arg(build)
        .args([
            "--target",
            "llvmbpf_vm",
            "--parallel",
            &env::var("NUM_JOBS").unwrap(),
        ])
        .status()
        .expect("failed to build llvmbpf");
    assert!(status.success());
    out
}

fn link_flags(flags: &str) {
    for flag in flags.split_whitespace() {
        if let Some(lib) = flag.strip_prefix("-l") {
            println!("cargo:rustc-link-lib={lib}");
        } else if let Some(dir) = flag.strip_prefix("-L") {
            println!("cargo:rustc-link-search=native={dir}");
        } else if flag == "-pthread" {
            println!("cargo:rustc-link-lib=pthread");
        } else if let Some(file) = Path::new(flag).file_name().and_then(|n| n.to_str()) {
            assert!(
                Path::new(flag).is_absolute(),
                "unsupported native link flag {flag}"
            );
            println!(
                "cargo:rustc-link-search=native={}",
                Path::new(flag).parent().unwrap().display()
            );
            println!("cargo:rustc-link-lib=dylib:+verbatim={file}");
        }
    }
}

fn main() {
    for key in ["LLVMBPF_LIB_DIR", "LLVM_DIR", "SPDLOG_LIB_DIR"] {
        println!("cargo:rerun-if-env-changed={key}");
    }
    let config = llvm_config();
    let lib = if let Some(dir) = env::var_os("LLVMBPF_LIB_DIR") {
        let dir = PathBuf::from(dir)
            .canonicalize()
            .expect("invalid LLVMBPF_LIB_DIR");
        println!(
            "cargo:rerun-if-changed={}",
            dir.join("libllvmbpf_vm.a").display()
        );
        dir
    } else {
        for path in ["src", "include", "CMakeLists.txt", "example/CMakeLists.txt"] {
            println!("cargo:rerun-if-changed={path}");
        }
        build_native(&config)
    };
    println!("cargo:rustc-link-search=native={}", lib.display());
    println!("cargo:rustc-link-lib=static=llvmbpf_vm");
    let spdlog = env::var_os("SPDLOG_LIB_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| lib.join("build/_deps/spdlog-build"));
    if spdlog.join("libspdlog.a").is_file() {
        println!("cargo:rustc-link-search=native={}", spdlog.display());
        println!("cargo:rustc-link-lib=static=spdlog");
    } else {
        link_flags(&output(Path::new("pkg-config"), &["--libs", "spdlog"]));
    }
    println!(
        "cargo:rustc-link-search=native={}",
        output(&config, &["--libdir"])
    );
    link_flags(&output(&config, &["--libs", "--system-libs"]));
    println!("cargo:rustc-link-lib=stdc++");
}
