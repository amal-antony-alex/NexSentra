$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
try {
    wsl.exe -d Ubuntu -- sh deploy/build.sh
    if ($LASTEXITCODE) { throw 'Docker image build failed.' }
    wsl.exe -d Ubuntu -- docker image inspect --format '{{.Id}}' nexsentra:local
    if ($LASTEXITCODE) { throw 'Built image could not be inspected.' }
    Write-Host 'Built nexsentra:local using the Ubuntu WSL Docker engine.'
} finally { Pop-Location }
