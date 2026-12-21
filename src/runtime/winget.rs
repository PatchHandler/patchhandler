//! Pure package classification shared by receipts and Windows runtime protection.
// Manager releases do not identify a Node runtime branch.
pub(super) const NODE_MANAGERS: &[&str] = &[
    "AuthorSoftware.NVMWindows",
    "CoreyButler.NVMforWindows",
    "Nodist.Nodist",
    "Schniz.fnm",
    "Volta.Volta",
    "jasongin.nvs",
];

pub(crate) fn family(id: &str) -> Option<&'static str> {
    if NODE_MANAGERS.contains(&id) {
        return Some("nodejs");
    }
    if PYTHON_DISTRIBUTIONS.contains(&id) {
        return Some("python");
    }
    let product = id.split('.').take(2).collect::<Vec<_>>().join(".");
    Some(match product.as_str() {
        "Python.Python"
        | "Python.Launcher"
        | "Python.PythonInstallManager"
        | "Python.PythonEmbeddablePackage" => "python",
        "OpenJS.NodeJS" => "nodejs",
        "PHP.PHP" => "php",
        "Microsoft.DotNet" if id.starts_with("Microsoft.DotNet.Runtime.") => "dotnet-runtime",
        "Microsoft.DotNet" if id.starts_with("Microsoft.DotNet.AspNetCore.") => "aspnet-runtime",
        "Microsoft.DotNet" if id.starts_with("Microsoft.DotNet.DesktopRuntime.") => {
            "windowsdesktop-runtime"
        }
        "Microsoft.DotNet" if id.starts_with("Microsoft.DotNet.HostingBundle.") => "dotnet-hosting",
        "Microsoft.DotNet" if id.starts_with("Microsoft.DotNet.SDK.") => "dotnet-sdk",
        "Rustlang.Rust" | "Rustlang.Rustup" => "rust",
        "AdoptOpenJDK.OpenJDK"
        | "IBM.Semeru"
        | "OpenLogic.OpenJDK"
        | "SAP.SapMachine"
        | "ojdkbuild.openjdk"
        | "EclipseAdoptium.Temurin"
        | "Azul.Zulu"
        | "Azul.ZuluFX"
        | "BellSoft.LibericaJDK"
        | "BellSoft.LibericaJRE"
        | "Microsoft.OpenJDK"
        | "Oracle.JDK"
        | "Oracle.JavaRuntimeEnvironment"
        | "Amazon.Corretto" => "java",
        _ => return None,
    })
}

// These package versions do not establish the series of an installed interpreter.
pub(super) const PYTHON_DISTRIBUTIONS: &[&str] = &[
    "Anaconda.Anaconda3",
    "Anaconda.Miniconda3",
    "CondaForge.Mambaforge",
    "CondaForge.Mambaforge.PyPy3",
    "CondaForge.Miniforge3",
    "CondaForge.Miniforge3.PyPy3",
    "Microsoft.IronPython.2",
    "Microsoft.IronPython.3",
    "PyPy.PyPy.2.7",
    "PyPy.PyPy.3.9",
    "PyPy.PyPy.3.11",
    "winpython.winpython",
    "winpython.winpython-dot",
    "winpython.winpython-dot-pypy",
    "winpython.winpython-pypy",
];

/// Toolchains whose side-by-side registrations and defaults we cannot yet verify.
/// Keep their directory records searchable, but never treat them as ordinary apps.
pub fn manual_toolchain(id: &str) -> bool {
    let numeric_series = |prefix: &str| {
        id.strip_prefix(prefix).is_some_and(|suffix| {
            suffix
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        })
    };
    numeric_series("Microsoft.WindowsSDK.")
        || numeric_series("RubyInstallerTeam.Ruby.")
        || numeric_series("RubyInstallerTeam.RubyWithDevKit.")
        || numeric_series("Unity.Unity.")
        || numeric_series("Unity.Unity.CN.")
        || matches!(
            id,
            "Arm.ArmGnuToolchain"
                | "Arm.GnuArmEmbeddedToolchain"
                | "EaseFilter.FileMonitorSDK"
                | "EpicGames.EpicOnlineServicesSDK.CSharp"
                | "Git.SDK"
                | "Google.CloudSDK"
                | "Google.DartSDK"
                | "GoLang.Go"
                | "DenoLand.Deno"
                | "Julialang.Julia"
                | "Julialang.Juliaup"
                | "KhronosGroup.VulkanSDK"
                | "Microsoft.Azure.CloudHSM-ClientSDK"
                | "Microsoft.ServiceFabricSDK"
                | "Microsoft.msmpisdk"
                | "Microsoft.VisualStudio.BuildTools"
                | "Microsoft.VisualStudio.2017.BuildTools"
                | "Microsoft.VisualStudio.2019.BuildTools"
                | "Microsoft.VisualStudio.2022.BuildTools"
                | "Nvidia.CUDA"
                | "Nvidia.MDL-SDK"
                | "Nvidia.VideoEffectsSDK.20xx-Turing"
                | "Panic.PlaydateSDK"
                | "RenPy.RenPySDK"
                | "Swift.Toolchain"
                | "TheDocumentFoundation.LibreOffice.SDK"
                | "Thorlabs.ThorlabsDeviceSDK"
                | "zig.zig"
        )
}

#[test]
fn toolchains_require_preservation_evidence() {
    for id in [
        "Microsoft.WindowsSDK.10.0.26100",
        "KhronosGroup.VulkanSDK",
        "Swift.Toolchain",
        "Unity.Unity.6000",
        "Unity.Unity.CN.2022",
        "RubyInstallerTeam.RubyWithDevKit.3.4",
        "Nvidia.CUDA",
        "Git.SDK",
        "Microsoft.VisualStudio.2022.BuildTools",
    ] {
        assert!(manual_toolchain(id), "{id}");
        assert!(!super::parallel::same_branch(id, "1.0.0", "1.0.1"));
    }
    for id in [
        "Git.Git",
        "Unity.UnityHub",
        "Microsoft.WindowsSDK.10.Helper",
        "Microsoft.DotNet.SDK.9",
        "Python.Python.3.14",
        "Nvidia.CUDATool",
        "Unity.Unity.",
    ] {
        assert!(!manual_toolchain(id), "{id}");
    }
}
