# Run in PowerShell on Windows with Ubuntu WSL and Docker Engine.
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location -LiteralPath $repoRoot
try {
    $address = wsl.exe -d Ubuntu -- ip -4 -o addr show dev eth0
    if ($LASTEXITCODE) { throw 'Could not read the Ubuntu WSL interface address.' }
    $match = [regex]::Match(($address -join "`n"), '\binet\s+((?:\d{1,3}\.){3}\d{1,3})/')
    if (-not $match.Success) { throw 'Could not find the Ubuntu WSL IPv4 address.' }
    $wslIp = $match.Groups[1].Value
    $octets = $wslIp.Split('.') | ForEach-Object { [int]$_ }
    $privateAddress = $octets[0] -eq 10 -or
        ($octets[0] -eq 172 -and $octets[1] -ge 16 -and $octets[1] -le 31) -or
        ($octets[0] -eq 192 -and $octets[1] -eq 168)
    if (-not $privateAddress) { throw 'Refusing to bind the local demo outside a private WSL network.' }
    if (-not (Test-Path -LiteralPath '.env')) {
        wsl.exe -d Ubuntu -- python3 scripts/ops/bootstrap.py
        if ($LASTEXITCODE) { throw 'Credential generation failed.' }
    }
    $portSetting = Get-Content -LiteralPath '.env' | Where-Object { $_ -match '^NEXSENTRA_PORT=' } | Select-Object -First 1
    $port = if ($portSetting) { [int](($portSetting -split '=', 2)[1]) } else { 8080 }
    if ($port -lt 1 -or $port -gt 65535) { throw 'NEXSENTRA_PORT must be between 1 and 65535.' }
    $consoleUrl = "http://${wslIp}:${port}"
    wsl.exe -d Ubuntu -- sh deploy/build.sh
    if ($LASTEXITCODE) { throw 'Image build failed.' }
    wsl.exe -d Ubuntu -- env "NEXSENTRA_BIND=$wslIp" "CONSOLE_URL=$consoleUrl" docker compose up --no-build -d --wait --wait-timeout 180
    if ($LASTEXITCODE) { throw 'Compose startup failed. Check Docker and the migration logs.' }
    Write-Host "NexSentra is available at $consoleUrl. Keep the Ubuntu WSL distribution running while using the app. Press Ctrl+C to leave the monitor."
    wsl.exe -d Ubuntu -- env "NEXSENTRA_BIND=$wslIp" "CONSOLE_URL=$consoleUrl" docker compose wait api
} finally {
    Pop-Location
}
