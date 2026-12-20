# Read-only packaging inspection. No certificate enrollment, signing or app launch.
[CmdletBinding(DefaultParameterSetName='Release')]
param(
    [Parameter(Mandatory)][string]$Folder,
    [Parameter(Mandatory,ParameterSetName='Development')][switch]$ExpectUnsigned,
    [Parameter(ParameterSetName='Release')][ValidatePattern('^[0-9A-Fa-f]{64}$')]
    [string]$ExpectedCertificateSha256
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = Get-Item -LiteralPath $Folder -Force
if (!$root.PSIsContainer -or $root.PSProvider.Name -ne 'FileSystem' -or
    ($root.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Expected a regular extracted package directory.'
}
$rows = foreach ($name in 'patchhandler.exe','patchhandler-desktop.exe') {
    $item = Get-Item -LiteralPath (Join-Path $root.FullName $name) -Force
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Unexpected package member.'
    }
    $guard = [IO.File]::Open($item.FullName,'Open','Read','Read')
    try {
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
