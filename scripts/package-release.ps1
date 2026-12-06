param(
    [string]$Version = ""
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
try {
    if ([string]::IsNullOrWhiteSpace($Version)) {
        $inWorkspacePkg = $false
        foreach ($line in Get-Content -Path (Join-Path $repoRoot "Cargo.toml")) {
            $trimmed = $line.Trim()
            if ($trimmed -match '^\[(.+)\]$') {
                $inWorkspacePkg = ($Matches[1] -eq "workspace.package")
                continue
            }
            if ($inWorkspacePkg -and $trimmed -match '^version\s*=\s*"([^"]+)"') {
                $Version = $Matches[1]
                break
            }
        }
        if ([string]::IsNullOrWhiteSpace($Version)) {
            $Version = "0.1.0"
        }
    }

    $Version = $Version.Trim() -replace '^v', ''
    if ([string]::IsNullOrWhiteSpace($Version)) {
        throw "Release version cannot be empty."
    }

    & cargo build --release --locked --workspace
    if ($LASTEXITCODE -ne 0) {
        throw "cargo build --release --locked --workspace failed with exit code $LASTEXITCODE"
    }

    $distDir = Join-Path $repoRoot "dist"
    $packageName = "envdrop-$Version-windows-x86_64"
    $stageDir = Join-Path $distDir $packageName
    $relayStageDir = Join-Path $stageDir "deploy\relay"
    $zipName = "$packageName.zip"
    $zipPath = Join-Path $distDir $zipName
    $sumsPath = Join-Path $distDir "SHA256SUMS.txt"

    if (-not (Test-Path $distDir)) {
        New-Item -ItemType Directory -Path $distDir | Out-Null
    }
    if (Test-Path $stageDir) {
        Remove-Item -Recurse -Force $stageDir
    }
    if (Test-Path $zipPath) {
        Remove-Item -Force $zipPath
    }

    New-Item -ItemType Directory -Path $stageDir | Out-Null
    New-Item -ItemType Directory -Path $relayStageDir | Out-Null

    foreach ($binName in @("envdrop-app.exe", "envdrop-relay.exe")) {
        $binSrc = Join-Path $repoRoot (Join-Path "target\release" $binName)
        if (-not (Test-Path $binSrc)) {
            throw "Missing release binary: $binSrc"
        }
        Copy-Item -Path $binSrc -Destination $stageDir -Force
    }

    foreach ($doc in @("README.md", "PROTOCOL.md")) {
        $docSrc = Join-Path $repoRoot $doc
        if (Test-Path $docSrc) {
            Copy-Item -Path $docSrc -Destination $stageDir -Force
        }
    }

    $securitySrc = Join-Path $repoRoot "SECURITY.md"
    if (Test-Path $securitySrc) {
        Copy-Item -Path $securitySrc -Destination $stageDir -Force
    }

    foreach ($relayFile in @("Dockerfile", "docker-compose.yml", "nginx.conf", "README.md")) {
        $relaySrc = Join-Path $repoRoot (Join-Path "deploy\relay" $relayFile)
        if (Test-Path $relaySrc) {
            Copy-Item -Path $relaySrc -Destination $relayStageDir -Force
        }
    }

    Compress-Archive -Path $stageDir -DestinationPath $zipPath -Force
    Remove-Item -Recurse -Force $stageDir

    $hash = (Get-FileHash -Algorithm SHA256 -Path $zipPath).Hash.ToLowerInvariant()
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($sumsPath, "$hash  $zipName`n", $utf8NoBom)

    Write-Output "Archive: $zipPath"
    Write-Output "SHA256:  $hash"
}
finally {
    Pop-Location
}
