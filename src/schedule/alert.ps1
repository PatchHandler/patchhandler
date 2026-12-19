$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
$tray = New-Object System.Windows.Forms.NotifyIcon
try {
    $tray.Icon = [System.Drawing.SystemIcons]::Information
    if ([System.IO.File]::Exists($env:PH_ICON)) {
        $tray.Icon = [System.Drawing.Icon]::ExtractAssociatedIcon($env:PH_ICON)
    }
    $tray.Text = 'PatchHandler'
    $tray.Visible = $true
    $tray.ShowBalloonTip(6000, 'PatchHandler', $env:PH_MESSAGE, [System.Windows.Forms.ToolTipIcon]::Info)
    Start-Sleep -Seconds 6
} finally {
    $tray.Visible = $false
    $tray.Dispose()
}
