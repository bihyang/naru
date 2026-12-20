param(
    [string]$MsiPath = (Join-Path $PSScriptRoot 'winfsp.msi'),
    [switch]$VerifyOnly
)
$ErrorActionPreference = 'Stop'
$version = '2.2.26323'
$expectedHash = '36CE01F9EEDBBE6842B7FB4BEDC79D7D4F71983E8ACEB6877B46A07B331C7E19'
$officialUrl = "https://github.com/winfsp/winfsp/releases/download/v2.2/winfsp-$version.msi"
function Assert-WinFspPackage([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw 'Pinned WinFsp MSI missing.' }
    $actualHash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
    if ($actualHash -ne $expectedHash) { throw "WinFsp MSI SHA-256 mismatch; expected WinFsp $version." }
    $sig = Get-AuthenticodeSignature -LiteralPath $Path
    if ($sig.Status -ne 'Valid' -or -not $sig.SignerCertificate -or $sig.SignerCertificate.Subject -notmatch '(?:^|,\s*)CN=NAVIMATICS LLC(?:,|$)') {
        throw "WinFsp MSI signature or publisher not verified: $($sig.Status)."
    }
}
if ($VerifyOnly) {
    Assert-WinFspPackage $MsiPath
    Write-Output "WinFsp ${version}: pinned SHA-256 and publisher signature verified."
    return
}
if ($PSBoundParameters.ContainsKey('MsiPath')) { throw 'Use the default installer cache when building; -MsiPath is only for -VerifyOnly.' }
if (-not (Test-Path -LiteralPath $MsiPath)) {
    $download = Join-Path $PSScriptRoot ('winfsp-' + [guid]::NewGuid().ToString('N') + '.partial.msi')
    try {
        Invoke-WebRequest -UseBasicParsing -Uri $officialUrl -OutFile $download
        Assert-WinFspPackage $download
        Move-Item -LiteralPath $download -Destination $MsiPath
    }
    finally {
        if (Test-Path -LiteralPath $download) { Remove-Item -LiteralPath $download -Force }
    }
}
Assert-WinFspPackage $MsiPath
$iscc = @("$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
          "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
          "$env:ProgramFiles\Inno Setup 6\ISCC.exe") | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
if (-not $iscc) { throw 'Inno Setup 6 (ISCC.exe) is required.' }
& $iscc (Join-Path $PSScriptRoot 'naru.iss')
if ($LASTEXITCODE -ne 0) { throw "ISCC failed: $LASTEXITCODE" }

