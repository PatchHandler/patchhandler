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
