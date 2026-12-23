$ErrorActionPreference = "Stop"
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$venvPython = Join-Path $projectRoot ".venv\Scripts\python.exe"
if (-not (Test-Path -LiteralPath $venvPython -PathType Leaf)) { throw "Run .\scripts\install.ps1 first." }
Push-Location $projectRoot
try {
    & $venvPython -m uvicorn app.main:app --host 127.0.0.1 --port 8765
    if ($LASTEXITCODE -ne 0) { throw "StegoVault stopped with exit code $LASTEXITCODE." }
} finally {
    Pop-Location
}
