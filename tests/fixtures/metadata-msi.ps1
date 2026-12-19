# Synthetic property table only. No installation actions, files or executable payload.
$ErrorActionPreference = 'Stop'
$engine = New-Object -ComObject WindowsInstaller.Installer
$db = $engine.OpenDatabase($env:PATCHHANDLER_MSI, 3)
$summary = $db.SummaryInformation(2)
$summary.Property(7) = $env:PATCHHANDLER_TEMPLATE
$summary.Property(14) = 200
$summary.Persist()
$view = $db.OpenView('CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` CHAR(0) NOT NULL LOCALIZABLE PRIMARY KEY `Property`)')
$view.Execute()
$view.Close()
$props = @{
    ProductName = 'Mozilla Firefox 162.0.1 x64 en-US'
    ProductVersion = '162.0.1.0'
    Manufacturer = 'Mozilla'
    ProductCode = '{1294A4C5-9977-480F-9497-C0EA1E630130}'
    UpgradeCode = '{3118AB4C-B433-4FBB-B9FA-8F9CA4B5C103}'
    ALLUSERS = '1'
}
foreach ($key in $props.Keys) {
    $view = $db.OpenView('INSERT INTO `Property` (`Property`, `Value`) VALUES (?, ?)')
    $row = $engine.CreateRecord(2)
    $row.StringData(1) = $key
    $row.StringData(2) = $props[$key]
    $view.Execute($row)
    $view.Close()
}
$db.Commit()
