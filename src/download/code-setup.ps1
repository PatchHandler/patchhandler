# Inspect the locked setup copy without loading or running its code.
$ErrorActionPreference = 'Stop'
try {
    $info = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($env:PATCHHANDLER_SETUP)
    if (([string]$info.CompanyName).Trim() -cne 'Microsoft Corporation' -or
        ([string]$info.ProductName).Trim() -cne 'Visual Studio Code' -or
        ([string]$info.FileDescription).Trim() -cne 'Visual Studio Code Setup' -or
        ([string]$info.ProductVersion).Trim() -cne $env:PATCHHANDLER_VERSION -or
        ([string]$info.FileVersion).Trim() -cne $env:PATCHHANDLER_VERSION) {
        exit 5
    }
    exit 0
} catch {
    exit 6
}
