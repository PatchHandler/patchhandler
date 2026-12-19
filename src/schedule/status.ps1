$ErrorActionPreference = 'Stop'
$sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$name = "PatchHandler-Check-$sid"
$service = New-Object -ComObject Schedule.Service
$service.Connect()
$folder = $service.GetFolder('\')
try {
    $job = $folder.GetTask($name)
} catch {
    if ($_.Exception.HResult -eq -2147024894) { 'off'; exit 0 }
    throw
}
$def = $job.Definition
if (!$job.Enabled -or $def.Actions.Count -ne 1 -or $def.Triggers.Count -ne 1 -or
    $def.RegistrationInfo.Description -cne 'PatchHandler local software check' -or
    $def.Principal.LogonType -ne 3 -or $def.Principal.RunLevel -ne 0 -or
    $def.Settings.WakeToRun -or $def.Settings.Hidden) { exit 2 }
$owner = $def.Principal.UserId
if ($owner -ne $sid) {
    $account = New-Object System.Security.Principal.NTAccount($owner)
    if ($account.Translate([System.Security.Principal.SecurityIdentifier]).Value -ne $sid) { exit 2 }
}
$a = $def.Actions.Item(1)
$t = $def.Triggers.Item(1)
if ($a.Type -ne 0 -or $a.Path -ne $env:PH_CHECK_EXE -or
    $a.WorkingDirectory -ne $env:PH_CHECK_DIR -or $a.Arguments -cne 'scheduled-check --refresh' -or
    $t.Type -ne 2 -or !$t.Enabled -or $t.DaysInterval -ne 1 -or
    $t.Repetition.Interval -or $t.EndBoundary -or $t.RandomDelay -notin @('', 'PT0S', $null) -or
    $t.StartBoundary -notmatch '^2020-01-01T([01][0-9]|2[0-3]):00:00$') { exit 2 }
$Matches[1]
