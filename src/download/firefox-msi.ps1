# Read the MSI database only. Never instantiate an installation session.
$ErrorActionPreference = 'Stop'
try {
    $engine = New-Object -ComObject WindowsInstaller.Installer
    $db = $engine.OpenDatabase($env:PATCHHANDLER_MSI, 0)
    $template = $db.SummaryInformation(0).Property(7)
    if ($template -cnotmatch '^x64;[0-9]*$') { exit 5 }
    $expected = @{
        ProductName = "Mozilla Firefox $env:PATCHHANDLER_VERSION x64 en-US"
        ProductVersion = $env:PATCHHANDLER_EMBEDDED
        Manufacturer = 'Mozilla'
        ProductCode = '{1294A4C5-9977-480F-9497-C0EA1E630130}'
        UpgradeCode = '{3118AB4C-B433-4FBB-B9FA-8F9CA4B5C103}'
        ALLUSERS = '1'
    }
    $view = $db.OpenView('SELECT `Property`, `Value` FROM `Property`')
    $view.Execute()
    $seen = @{}
    while ($null -ne ($record = $view.Fetch())) {
        $key = $record.StringData(1)
        if ($expected.ContainsKey($key)) {
            if ($seen.ContainsKey($key) -or $record.StringData(2) -cne $expected[$key]) { exit 5 }
            $seen[$key] = $true
        }
    }
    $view.Close()
    if ($seen.Count -ne $expected.Count) { exit 5 }
    exit 0
} catch { exit 6 }
