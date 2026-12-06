use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const OPENBCM_DEFINES: &[&str] = &[
    "-D_REENTRANT",
    "-DLINUX",
    "-DALPM_ENABLE",
    "-DBCM_PORT_DEFAULT_DISABLE",
    "-DVENDOR_CALHOUN",
    "-DVENDOR_GAMMA",
    "-DVENDOR_BROADCOM",
    "-DBCM_56960_A0=1",
    "-DBCM_56870_A0=1",
    "-DNO_BCM_5675_A0",
    "-DNO_BCM_56102_A0",
    "-DNO_BCM_56112_A0",
    "-DNO_BCM_56142_A0",
    "-DNO_BCM_56218_A0",
    "-DNO_BCM_56224_A0",
    "-DNO_BCM_56224_B0",
    "-DNO_BCM_56304_B0",
    "-DNO_BCM_56314_A0",
    "-DNO_BCM_56440_A0",
    "-DNO_BCM_56440_B0",
    "-DNO_BCM_56504_A0",
    "-DNO_BCM_56504_B0",
    "-DNO_BCM_56514_A0",
    "-DNO_BCM_56580_A0",
    "-DNO_BCM_56624_A0",
    "-DNO_BCM_56624_B0",
    "-DNO_BCM_56634_A0",
    "-DNO_BCM_56634_B0",
    "-DNO_BCM_56685_A0",
    "-DNO_BCM_56685_B0",
    "-DNO_BCM_56700_A0",
    "-DNO_BCM_56725_A0",
    "-DNO_BCM_56800_A0",
    "-DNO_BCM_56820_A0",
    "-DNO_BCM_56840_A0",
    "-DNO_BCM_56840_B0",
    "-DNO_BCM_56860_A0",
    "-DLONGS_ARE_64BITS",
    "-DPTRS_ARE_64BITS",
    "-DPHYS_ADDRS_ARE_64BITS",
    "-DSAL_SPL_LOCK_ON_IRQ",
    "-DSYS_BE_PIO=0",
    "-DSYS_BE_PACKET=0",
    "-DSYS_BE_OTHER=0",
    "-DLE_HOST=1",
    "-DBCM_PLATFORM_STRING=\"X86\"",
    "-DSAL_BDE_DMA_MEM_DEFAULT=16",
    "-DNO_BCM_53314_A0",
    "-DNO_BCM_56524_A0",
    "-DNO_BCM_56524_B0",
    "-DNO_BCM_53324_A0",
    "-DNO_BCM_56334_A0",
    "-DNO_BCM_56334_B0",
    "-DNO_BCM_56640_A0",
    "-DNO_BCM_56850_A0",
    "-DNO_BCM_56340_A0",
    "-DNO_BCM_56150_A0",
    "-DNO_BCM_53400_A0",
    "-DNO_BCM_56160_A0",
    "-DNO_BCM_56560_A0",
    "-DNO_BCM_56560_B0",
    "-DNO_BCM_56270_A0",
    "-DNO_BCM_56965_A0",
    "-DNO_BCM_56970_A0",
    "-DNO_BCM_56980_A0",
    "-DNO_BCM_56980_B0",
    "-DNO_BCM_53570_A0",
    "-DNO_BCM_53570_B0",
    "-DNO_BCM_53540_A0",
    "-DNO_BCM_56670_A0",
    "-DNO_BCM_56370_A0",
    "-DNO_BCM_56770_A0",
    "-DNO_BCM_56670_B0",
    "-DNO_BCM_56275_A0",
    "-DNO_BCM_56470_A0",
    "-DNO_BCM_56070_A0",
    "-DNO_BCM_56670_C0",
    "-DNO_BCM_56680_A0",
    "-DNO_BCM_56680_B0",
    "-DNO_BCM_56260_A0",
    "-DNO_BCM_56260_B0",
    "-DNO_BCM_56450_A0",
    "-DNO_BCM_56450_B0",
    "-DNO_BCM_56450_B1",
    "-DUSE_SCACHE_DIRTY_BIT",
    "-DINCLUDE_L3",
    "-DINCLUDE_I2C",
    "-DINCLUDE_MEM_SCAN",
    "-DINCLUDE_EDITLINE",
    "-DINCLUDE_KNET",
    "-DINCLUDE_RCPU",
    "-DNOT_DNX_ONLY_SUPPORT",
    "-DBCM_RPC_SUPPORT",
    "-DBCM_ESW_SUPPORT",
    "-DINCLUDE_LIB_CPUDB",
    "-DINCLUDE_LIB_CPUTRANS",
    "-DINCLUDE_LIB_DISCOVER",
    "-DINCLUDE_LIB_STKTASK",
    "-DDISCOVER_APP_DATA_BOARDID",
    "-DBCM_API_VERBOSE_LOGGING=0",
    "-DINCLUDE_PHY_522X",
    "-DINCLUDE_PHY_54XX",
    "-DINCLUDE_PHY_5464",
    "-DINCLUDE_PHY_5421S",
    "-DINCLUDE_PHY_5482",
    "-DINCLUDE_PHY_54616",
    "-DINCLUDE_PHY_54680",
    "-DINCLUDE_PHY_54680E",
    "-DINCLUDE_PHY_52681E",
    "-DINCLUDE_PHY_54880E",
    "-DINCLUDE_PHY_54682",
    "-DINCLUDE_PHY_54684",
    "-DINCLUDE_PHY_54640",
    "-DINCLUDE_PHY_54640E",
    "-DINCLUDE_PHY_54880",
    "-DINCLUDE_PHY_SERDES",
    "-DINCLUDE_PHY_SIMUL",
    "-DINCLUDE_PHY_8703",
    "-DINCLUDE_PHY_8705",
    "-DINCLUDE_PHY_8706",
    "-DINCLUDE_PHY_8072",
    "-DINCLUDE_PHY_8040",
    "-DINCLUDE_PHY_8481",
    "-DINCLUDE_PHY_8750",
    "-DINCLUDE_PHY_8729",
    "-DINCLUDE_PHY_84740",
    "-DINCLUDE_PHY_84756",
    "-DINCLUDE_PHY_54380",
    "-DINCLUDE_PHY_542XX",
    "-DINCLUDE_PHY_84334",
    "-DINCLUDE_PHY_84728",
    "-DINCLUDE_PHY_84749",
    "-DINCLUDE_PHY_84328",
    "-DINCLUDE_PHY_84793",
    "-DINCLUDE_PHY_82328",
    "-DINCLUDE_PHY_82381",
    "-DINCLUDE_PHY_82780",
    "-DINCLUDE_PHY_82764",
    "-DINCLUDE_PHY_EGPHY28",
    "-DINCLUDE_PHY_82864",
    "-DINCLUDE_PHY_82109",
    "-DINCLUDE_PHY_EGPHY16",
    "-DINCLUDE_PHY_8806X",
    "-DINCLUDE_LONGREACH",
    "-DNO_FRAMER_LIB_BUILD",
    "-D__BSD_SOURCE",
    "-DUNIX",
    "-DPHYMOD_SUPPORT",
    "-DPHYMOD_TIER1_SUPPORT",
    "-DPHYMOD_INCLUDE_CUSTOM_CONFIG",
    "-DPHYMOD_DIAG",
    "-DPORTMOD_DIAG",
    "-DPORTMOD_SUPPORT",
    "-DCANCUN_SUPPORT",
    "-DPCIEPHY_SUPPORT",
    "-DPCIEPHY_INCLUDE_CUSTOM_CONFIG=1",
    "-DPCIEPHY_DIAG_SUPPORT",
    "-DBROADCOM_DEBUG",
    "-DLINUX_SAL_DMA_ALLOC_OVERRIDE",
];

const OPENBCM_INCLUDE_SUFFIXES: &[&str] = &[
    "src/appl/cint",
    "",
    "include",
    "src/soc/phy/chip/koi/merlin_koi_src",
    "libs/phymod/chip",
    "src/soc/phy/chip/orca/eagle_orca_src",
    "libs/phymod/include",
    "libs/pciephy/include",
    "src/soc/phy/phy8806x/include",
    "systems",
    "systems/linux/kernel/modules/include",
    "systems/bde/linux/include",
];

fn non_empty_env(name: &str) -> Option<String> {
    env::var(name).ok().filter(|v| !v.is_empty())
}

fn ensure_unsafe_extern_blocks(bindings_path: &Path) {
    let text = fs::read_to_string(bindings_path)
        .unwrap_or_else(|err| panic!("failed to read generated bindings: {err}"));
    let mut changed = false;
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim_start();
        if trimmed.starts_with("extern \"C\" {") {
            let indent_len = line.len() - trimmed.len();
            out.push_str(&line[..indent_len]);
            out.push_str("unsafe ");
            out.push_str(trimmed);
            changed = true;
        } else {
            out.push_str(line);
        }
    }
    if changed {
        fs::write(bindings_path, out).unwrap_or_else(|err| {
            panic!("failed to rewrite generated bindings for Rust 2024: {err}")
        });
    }
}

fn generate_bindings(out_bindings: &Path) {
    if let Some(prebuilt) = non_empty_env("LYPY_OPENBCM_BINDINGS") {
        println!("cargo:rerun-if-changed={prebuilt}");
        fs::copy(&prebuilt, out_bindings).unwrap_or_else(|err| {
            panic!("failed to copy pre-generated OpenBCM bindings from {prebuilt}: {err}")
        });
        return;
    }

    let sdk_dir = non_empty_env("LYPY_OPENBCM_SDK_DIR").unwrap_or_else(|| {
        panic!(
            "openbcm feature requires either LYPY_OPENBCM_SDK_DIR (to run bindgen on wrapper.h) \
             or LYPY_OPENBCM_BINDINGS (path to pre-generated bindings). \
             To build or test without the OpenBCM SDK, pass --no-default-features."
        )
    });

    let bindgen = non_empty_env("LYPY_BINDGEN").unwrap_or_else(|| "bindgen".to_string());
    let mut cmd = Command::new(&bindgen);
    cmd.arg("wrapper.h").arg("-o").arg(out_bindings).arg("--");
    for flag in OPENBCM_DEFINES {
        cmd.arg(flag);
    }
    for suffix in OPENBCM_INCLUDE_SUFFIXES {
        let path = if suffix.is_empty() {
            sdk_dir.clone()
        } else {
            format!("{sdk_dir}/{suffix}")
        };
        cmd.arg(format!("-I{path}"));
    }
    if let Some(extra) = non_empty_env("LYPY_OPENBCM_BINDGEN_EXTRA_FLAGS") {
        for flag in extra.split_whitespace() {
            cmd.arg(flag);
        }
    }

    let status = cmd.status().unwrap_or_else(|err| {
        panic!(
            "failed to run bindgen executable '{bindgen}': {err}. \
             Install bindgen or set LYPY_BINDGEN, or pass LYPY_OPENBCM_BINDINGS."
        )
    });
    if !status.success() {
        panic!("bindgen failed with status {status}");
    }
    ensure_unsafe_extern_blocks(out_bindings);
}

fn main() {
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_OPENBCM");
    println!("cargo:rerun-if-env-changed=LYPY_OPENBCM_LIB_DIR");
    println!("cargo:rerun-if-env-changed=LYPY_OPENBCM_BINDINGS");
    println!("cargo:rerun-if-env-changed=LYPY_OPENBCM_SDK_DIR");
    println!("cargo:rerun-if-env-changed=LYPY_BINDGEN");
    println!("cargo:rerun-if-env-changed=LYPY_OPENBCM_BINDGEN_EXTRA_FLAGS");
    println!("cargo:rerun-if-changed=wrapper.h");

    if env::var_os("CARGO_FEATURE_OPENBCM").is_none() {
        return;
    }

    let lib_dir = non_empty_env("LYPY_OPENBCM_LIB_DIR").unwrap_or_else(|| {
        panic!(
            "openbcm feature requires LYPY_OPENBCM_LIB_DIR to be set to the directory containing \
             built OpenBCM static archives. To build or test without the OpenBCM SDK, pass \
             --no-default-features."
        )
    });

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR must be set by Cargo"));
    generate_bindings(&out_dir.join("bindings.rs"));

    println!("cargo:rustc-link-arg=-Wl,--start-group");
    for obj in ["platform_defines.o", "version.o"] {
        let obj_path = format!("{lib_dir}/{obj}");
        if Path::new(&obj_path).exists() {
            println!("cargo:rustc-link-arg={obj_path}");
        }
    }
    let mut libs: Vec<String> = fs::read_dir(&lib_dir)
        .unwrap_or_else(|err| panic!("failed to read LYPY_OPENBCM_LIB_DIR '{lib_dir}': {err}"))
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("a"))
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    libs.sort();
    for lib in &libs {
        println!("cargo:rustc-link-arg={lib}");
    }
    println!("cargo:rustc-link-arg=-Wl,--end-group");
    println!("cargo:rustc-link-arg=-lm");
    println!("cargo:rustc-link-arg=-lrt");
    println!("cargo:rustc-link-arg=-ldl");
    println!("cargo:rustc-link-arg=-lpthread");
}
