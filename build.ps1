$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    wsl.exe -d Ubuntu -- sh build.sh
    if ($LASTEXITCODE) { throw 'Docker image build failed.' }
    wsl.exe -d Ubuntu -- docker image inspect --format '{{.Id}}' nexsentra:local
    if ($LASTEXITCODE) { throw 'Built image could not be inspected.' }
    Write-Host 'Built nexsentra:local using the Ubuntu WSL Docker engine.'
} finally { Pop-Location }
