# SparLang One-Line Standalone Installer (Windows x86_64 & ARM64)
# Zero-MSVC, zero-MinGW, zero-LLVM, SHA-256 verified before install.
# Usage (PowerShell 5.1+ or 7+):
#   irm https://raw.githubusercontent.com/sparlang/spar/main/scripts/install.ps1 | iex
#   $env:SPAR_VERSION = "v0.9.5"; irm https://raw.githubusercontent.com/sparlang/spar/main/scripts/install.ps1 | iex
#   $env:GITHUB_TOKEN = "..."; .\scripts\install.ps1   # optional Bearer auth for private repos / higher API limits

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$Repo = "sparlang/spar"
$Version = if ($env:SPAR_VERSION) { $env:SPAR_VERSION } else { "latest" }
$InstallDir = if ($env:SPAR_INSTALL_DIR) { $env:SPAR_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "SparLang\bin" }
$AuthToken = if (-not [string]::IsNullOrWhiteSpace($env:GITHUB_TOKEN)) { $env:GITHUB_TOKEN.Trim() }
             elseif (-not [string]::IsNullOrWhiteSpace($env:GH_TOKEN)) { $env:GH_TOKEN.Trim() }
             else { $null }

$Arch = $env:PROCESSOR_ARCHITECTURE
if ($env:PROCESSOR_ARCHITEW6432) { $Arch = $env:PROCESSOR_ARCHITEW6432 }

switch ($Arch.ToUpperInvariant()) {
    "AMD64" { $PlatSuffix = "windows-x86_64.exe" }
    "ARM64" { $PlatSuffix = "windows-arm64.exe" }
    default { throw "Unsupported Windows architecture: $Arch (supported: AMD64, ARM64)" }
}

if ($Version -eq "latest") {
    $BaseUrl = "https://github.com/$Repo/releases/latest/download"
} else {
    $BaseUrl = "https://github.com/$Repo/releases/download/$Version"
}

$TmpDir = Join-Path ([IO.Path]::GetTempPath()) ("spar-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

try {
    $ReleaseAssets = $null
    if ($AuthToken) {
        $ApiUrl = if ($Version -eq "latest") {
            "https://api.github.com/repos/$Repo/releases/latest"
        } else {
            "https://api.github.com/repos/$Repo/releases/tags/$Version"
        }
        $ApiHeaders = @{
            Authorization = "Bearer $AuthToken"
            Accept        = "application/vnd.github+json"
            "User-Agent"  = "spar-installer"
        }
        $RelResp = Invoke-RestMethod -Uri $ApiUrl -Headers $ApiHeaders -UseBasicParsing
        $ReleaseAssets = $RelResp.assets
    }

    function Fetch-ReleaseFile {
        param([string]$FileName, [string]$OutFile)
        if ($AuthToken) {
            $Match = $ReleaseAssets | Where-Object { $_.name -eq $FileName } | Select-Object -First 1
            if (-not $Match -or -not $Match.url) {
                throw "Release asset '$FileName' not found in $Repo ($Version)"
            }
            # RT-C4: Explicit 2-step redirect (PS 5.1 HttpWebRequest would otherwise forward Authorization
            # to Azure/S3 storage on 302, leaking GITHUB_TOKEN and causing HTTP 400/401!).
            $Req = [Net.HttpWebRequest]::Create($Match.url)
            $Req.Method = "GET"
            $Req.AllowAutoRedirect = $false
            $Req.Accept = "application/octet-stream"
            $Req.UserAgent = "spar-installer"
            $Req.Headers.Add("Authorization", "Bearer $AuthToken")
            $Resp = $Req.GetResponse()
            try {
                $Code = [int]$Resp.StatusCode
                if ($Code -ge 300 -and $Code -lt 400) {
                    $RedirectUrl = $Resp.Headers["Location"]
                    if (-not $RedirectUrl -or -not $RedirectUrl.StartsWith("https://")) {
                        throw "Invalid non-HTTPS redirect URL for release asset '$FileName' (fail-closed)"
                    }
                    Invoke-WebRequest -Uri $RedirectUrl -OutFile $OutFile -UseBasicParsing
                } else {
                    $InStream = $Resp.GetResponseStream()
                    $Fs = [IO.File]::Create($OutFile)
                    try { $InStream.CopyTo($Fs) } finally { $Fs.Dispose(); $InStream.Dispose() }
                }
            } finally {
                $Resp.Dispose()
            }
        } else {
            Invoke-WebRequest -Uri "$BaseUrl/$FileName" -OutFile $OutFile -UseBasicParsing
        }
    }

    # RT-C1: Fetch SHA256SUMS.txt first so versioned assets (spar-vX.Y.Z-windows-*.exe) resolve cleanly!
    $SumsTmp = Join-Path $TmpDir "SHA256SUMS.txt"
    Write-Host "Fetching checksum manifest ($Version) from $Repo..."
    Fetch-ReleaseFile -FileName "SHA256SUMS.txt" -OutFile $SumsTmp

    $Expected = $null
    $Asset = $null
    $Pattern = "^([0-9a-fA-F]{64})\s+\*?(spar-[^\s/\\]*-" + [Regex]::Escape($PlatSuffix) + ")$"
    foreach ($Line in (Get-Content -Path $SumsTmp)) {
        if ($Line -match $Pattern) {
            $Expected = $Matches[1].ToLowerInvariant()
            $Asset = $Matches[2]
            break
        }
    }
    if (-not $Expected -or -not $Asset) {
        throw "No asset ending in -$PlatSuffix found in SHA256SUMS.txt (fail-closed)"
    }

    $BinTmp = Join-Path $TmpDir $Asset
    Write-Host "Downloading $Asset from $Repo..."
    Fetch-ReleaseFile -FileName $Asset -OutFile $BinTmp

    $Actual = (Get-FileHash -Path $BinTmp -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($Actual -ne $Expected) {
        throw "SHA-256 mismatch for $Asset! expected=$Expected actual=$Actual"
    }
    Write-Host "SHA-256 verified: $Actual"

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $Dest = Join-Path $InstallDir "spar.exe"
    Move-Item -Path $BinTmp -Destination $Dest -Force

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $CleanPath = if ($UserPath) { $UserPath.TrimEnd(";") } else { "" }
    $Parts = if ($CleanPath) { $CleanPath.Split(";") } else { @() }
    if ($Parts -notcontains $InstallDir) {
        $NewPath = if ($CleanPath) { "$CleanPath;$InstallDir" } else { $InstallDir }
        [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
        $env:Path = "$env:Path;$InstallDir"
        Write-Host "Added $InstallDir to your User PATH."
    }

    Write-Host "Installed: $Dest"
    & $Dest --version
    Write-Host ""
    Write-Host "Try your first program:"
    Write-Host '  ''allow stdout'' + "`n" + ''run { print("Hello from SparLang!") }'' | Set-Content hello.spar'
    Write-Host "  spar run hello.spar"
} finally {
    if (Test-Path $TmpDir) {
        Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
