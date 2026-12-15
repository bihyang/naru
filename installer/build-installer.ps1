# Naru 설치 파일을 만든다: build\installer\NaruSetup-<버전>.exe
# 준비물: 먼저 Release 빌드, Inno Setup 6 (winget install JRSoftware.InnoSetup)
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$msi = Join-Path $here 'winfsp.msi'

# WinFsp 설치 파일(공식 서명본)을 받아 함께 넣는다.
if (-not (Test-Path $msi)) {
    $dl = Join-Path $env:TEMP ('winfsp-' + [guid]::NewGuid())
    winget download --id WinFsp.WinFsp -e -d $dl --accept-source-agreements --accept-package-agreements | Out-Null
    $got = Get-ChildItem $dl -Filter *.msi | Select-Object -First 1
    if (-not $got) { throw 'WinFsp MSI를 받지 못했습니다.' }
    $sig = Get-AuthenticodeSignature $got.FullName
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'NAVIMATICS') {
        throw "WinFsp MSI 서명이 올바르지 않습니다: $($sig.Status)"
    }
    Copy-Item $got.FullName $msi
    Remove-Item $dl -Recurse -Force
}

$iscc = @("$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
          "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
          "$env:ProgramFiles\Inno Setup 6\ISCC.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $iscc) { throw 'Inno Setup 6(ISCC.exe)을 찾지 못했습니다.' }
& $iscc (Join-Path $here 'naru.iss')
if ($LASTEXITCODE -ne 0) { throw "ISCC 실패: $LASTEXITCODE" }
