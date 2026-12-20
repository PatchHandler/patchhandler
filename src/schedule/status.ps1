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
$original = $job.Xml
$def = $job.Definition
if (!$job.Enabled -or $def.Actions.Count -ne 1 -or ($def.Triggers.Count -lt 1 -or $def.Triggers.Count -gt 7) -or
    $def.RegistrationInfo.Description -cne 'PatchHandler local software check' -or
    $def.Principal.LogonType -ne 3 -or $def.Principal.RunLevel -ne 0 -or
    $def.Settings.WakeToRun -or $def.Settings.Hidden) { exit 2 }
$owner = $def.Principal.UserId
if ($owner -ne $sid) {
    $account = New-Object System.Security.Principal.NTAccount($owner)
    if ($account.Translate([System.Security.Principal.SecurityIdentifier]).Value -ne $sid) { exit 2 }
}
$a = $def.Actions.Item(1)
if ($a.Type -ne 0 -or $a.Path -ne $env:PH_CHECK_EXE -or
    $a.WorkingDirectory -ne $env:PH_CHECK_DIR -or
    $a.Arguments -cnotin @('scheduled-check','scheduled-check --refresh') -or
    $def.Settings.MultipleInstances -ne 2 -or !$def.Settings.StartWhenAvailable -or
    $def.Settings.DisallowStartIfOnBatteries -or $def.Settings.StopIfGoingOnBatteries -or
    $def.Settings.ExecutionTimeLimit -ne 'PT15M') { exit 2 }
$times = @()
$login = $false
for ($i=1; $i -le $def.Triggers.Count; $i++) {
    $t = $def.Triggers.Item($i)
    if (!$t.Enabled -or $t.Repetition.Interval -or $t.EndBoundary) { exit 2 }
    if ($t.Type -eq 9) {
        if ($login -or $t.StartBoundary -or $t.Delay -notin @('', 'PT0S', $null)) { exit 2 }
        if ($t.UserId -ne $sid) {
            $account = New-Object System.Security.Principal.NTAccount($t.UserId)
            if ($account.Translate([System.Security.Principal.SecurityIdentifier]).Value -ne $sid) { exit 2 }
        }
        $login = $true
        continue
    }
    if ($t.Type -ne 2 -or $t.DaysInterval -ne 1 -or
        $t.RandomDelay -notin @('', 'PT0S', $null) -or
        $t.StartBoundary -notmatch '^2020-01-01T([01][0-9]|2[0-3]):([0-5][0-9]):00$') { exit 2 }
    $times += (60 * [int]$Matches[1] + [int]$Matches[2])
}
if ($times.Count -notin @(1,2,3,4,6)) { exit 2 }
$times = @($times | Sort-Object)
for ($i=1; $i -lt $times.Count; $i++) {
    if (($times[$i] - $times[$i-1]) -ne (1440 / $times.Count)) { exit 2 }
}
if ($customCalendar) { 'owned'; return }
$refresh = $a.Arguments -ceq 'scheduled-check --refresh'
'{0:00}:{1:00} {2} {3} {4}' -f [Math]::Floor($times[0] / 60), ($times[0] % 60), (24 / $times.Count), [int]$login, [int]$refresh
