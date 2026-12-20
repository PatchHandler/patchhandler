# Read-only packaging inspection. No certificate enrollment, signing or app launch.
[CmdletBinding(DefaultParameterSetName='Release')]
param(
    [Parameter(Mandatory)][string]$Folder,
    [ValidateSet('X64','Arm64')]
    [string]$Architecture = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString(),
    [Parameter(Mandatory,ParameterSetName='Development')][switch]$ExpectUnsigned,
    [Parameter(ParameterSetName='Release')][ValidatePattern('^[0-9A-Fa-f]{64}$')]
    [string]$ExpectedCertificateSha256
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
function Assert-PackageExecutable {
    param([IO.Stream]$Stream, [string]$Name)
    $cpu = switch ($Architecture) {
        'X64' { 0x8664 }
        'Arm64' { 0xaa64 }
        default { throw 'Unsupported Windows architecture.' }
    }
    $role = if ($Name -eq 'patchhandler.exe') { 3 } else { 2 }
    $reader = [IO.BinaryReader]::new($Stream, [Text.Encoding]::ASCII, $true)
    try {
        if ($Stream.Length -lt 64 -or $reader.ReadUInt16() -ne 0x5a4d) {
            throw "Invalid DOS header in $Name"
        }
        $Stream.Position = 60
        $offset = $reader.ReadUInt32()
        if ($offset -lt 64 -or $offset -gt 1MB -or $offset + 24 -gt $Stream.Length) {
            throw "Invalid PE offset in $Name"
        }
        $Stream.Position = $offset
        if ($reader.ReadUInt32() -ne 0x4550 -or $reader.ReadUInt16() -ne $cpu) {
            throw "Invalid PE signature or architecture in $Name"
        }
        $sections = $reader.ReadUInt16()
        $Stream.Position = $offset + 20
        $size = $reader.ReadUInt16()
        $flags = $reader.ReadUInt16()
        if ($sections -lt 1 -or $sections -gt 96 -or ($flags -band 0x2002) -ne 2 -or
            $size -lt 112 -or $offset + 24 + $size + 40 * $sections -gt $Stream.Length -or
            $reader.ReadUInt16() -ne 0x20b) {
            throw "Invalid PE32+ executable in $Name"
        }
        $Stream.Position = $offset + 24 + 68
        if ($reader.ReadUInt16() -ne $role) { throw "Wrong executable role for $Name" }
    } finally {
        $reader.Dispose()
        $Stream.Position = 0
    }
}

$root = Get-Item -LiteralPath $Folder -Force
if (!$root.PSIsContainer -or $root.PSProvider.Name -ne 'FileSystem' -or
    ($root.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Expected a regular extracted package directory.'
}
function Assert-PackageLayout {
    param([IO.DirectoryInfo]$Directory, [int]$Depth)
    $files = 'patchhandler.exe','patchhandler-desktop.exe','LICENSE','ICON-CREDITS.md','Alacritty-LICENSE.txt'
    foreach ($entry in $Directory.EnumerateFileSystemInfos()) {
        if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Linked package member.'
        }
        if ($entry.Attributes -band [IO.FileAttributes]::Directory) {
            if ($Depth -ge 4 -or $entry.Name -cnotmatch '\A[a-z0-9-]+\z' -or
                ($Depth -eq 0 -and $entry.Name -cnotin 'catalog','winget','cask')) {
                throw 'Unexpected package directory.'
            }
            Assert-PackageLayout -Directory $entry -Depth ($Depth + 1)
        } elseif (($Depth -eq 0 -and $entry.Name -cnotin $files) -or
            ($Depth -gt 0 -and $entry.Name -cnotmatch '\A(?:[a-z0-9.-]+[.](?:json|sig)|LICENSE[.]txt)\z')) {
            throw 'Unexpected package file.'
        }
    }
}
Assert-PackageLayout -Directory $root -Depth 0
$rows = foreach ($name in 'patchhandler.exe','patchhandler-desktop.exe') {
    $item = Get-Item -LiteralPath (Join-Path $root.FullName $name) -Force
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Unexpected package member.'
    }
    $guard = [IO.File]::Open($item.FullName,'Open','Read','Read')
    try {
        Assert-PackageExecutable -Stream $guard -Name $name
        $digest = (Get-FileHash -InputStream $guard -Algorithm SHA256).Hash
        $signature = Get-AuthenticodeSignature -LiteralPath $item.FullName
        $fingerprint = $null
        if ($signature.SignerCertificate) {
            $sha = [Security.Cryptography.SHA256]::Create()
            try {
                $fingerprint = [BitConverter]::ToString($sha.ComputeHash($signature.SignerCertificate.RawData)).Replace('-','')
            } finally { $sha.Dispose() }
        }
        $signed = $signature.Status -eq 'Valid' -and $signature.SignatureType -eq 'Authenticode' -and
            $null -ne $signature.TimeStamperCertificate -and $ExpectedCertificateSha256 -and
            $fingerprint -eq $ExpectedCertificateSha256
        [pscustomobject]@{
            file = $name
            architecture = $Architecture
            sha256 = $digest
            status = [string]$signature.Status
            certificateSha256 = $fingerprint
            timestampPresent = $null -ne $signature.TimeStamperCertificate
            releaseSignatureMatches = [bool]$signed
        }
    } finally { $guard.Dispose() }
}
$rows | ConvertTo-Json -Depth 3
if ($ExpectUnsigned) {
    if (@($rows | Where-Object { $_.status -ne 'NotSigned' }).Count) {
        throw 'Unexpected signature state for unsigned development build.'
    }
} elseif (@($rows | Where-Object { !$_.releaseSignatureMatches }).Count) {
    throw 'Release signature check failed. Both files require valid timestamped embedded signatures matching the reviewed certificate.'
}
