$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

Write-Host "== VulnTrace AI setup ==" -ForegroundColor Cyan
if (-not (Test-Path ".venv\Scripts\python.exe")) {
    Write-Host "Creating Python virtual environment..."
    $Created = $false
    try {
        py -3.12 -m venv .venv
        if ($LASTEXITCODE -eq 0) { $Created = $true }
    } catch { }
    if (-not $Created) {
        python -m venv .venv
        if ($LASTEXITCODE -ne 0) { throw "Could not create a Python virtual environment." }
    }
}

$Py = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $Py)) { throw "Could not create the Python environment." }

Write-Host "Installing dependencies..."
& $Py -m pip install -r requirements.txt
if ($LASTEXITCODE -ne 0) { throw "Dependency installation failed." }

Write-Host "Configuring and validating Neon (existing database will not be modified)..." -ForegroundColor Cyan
& $Py setup_neon.py
if ($LASTEXITCODE -ne 0) { throw "Neon validation did not pass. No database changes were made." }

Write-Host "Starting VulnTrace AI at http://127.0.0.1:5000" -ForegroundColor Green
& $Py app.py
