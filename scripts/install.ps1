$ErrorActionPreference = "Stop"
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Push-Location $projectRoot
try {
    $pythonLauncher = Get-Command py.exe -ErrorAction SilentlyContinue
    if ($pythonLauncher) {
        $available = & $pythonLauncher.Source -0p 2>$null
        if ($LASTEXITCODE -eq 0 -and $available -match "3\.(?:1[2-9]|[2-9][0-9])") {
            & $pythonLauncher.Source -3 -m venv .venv
        } else {
            throw "Python 3.12 or newer was not found. Install Python 3.12+ and rerun this script."
        }
    } else {
        $pythonCommand = Get-Command python.exe -ErrorAction SilentlyContinue
        if (-not $pythonCommand) { throw "Python 3.12 or newer is required." }
        $version = & $pythonCommand.Source --version
        if ($version -notmatch "Python 3\.(?:1[2-9]|[2-9][0-9])") { throw "Python 3.12 or newer is required." }
        & $pythonCommand.Source -m venv .venv
    }
    if ($LASTEXITCODE -ne 0) { throw "Could not create .venv." }

    $venvPython = Join-Path $projectRoot ".venv\Scripts\python.exe"
    & $venvPython -m pip install -r requirements.lock
    if ($LASTEXITCODE -ne 0) { throw "Could not install StegoVault's locked dependencies." }
    Write-Host "StegoVault is installed. Run .\scripts\start.ps1 to open the local studio."
} finally {
    Pop-Location
}
