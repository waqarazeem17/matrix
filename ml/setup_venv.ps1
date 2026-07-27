# Creates the Matrix ML training environment. No Docker, no services, no containers.
# Run from the repository root:  .\ml\setup_venv.ps1

$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
$venv = Join-Path $repo ".venv-ml"

if (-not (Test-Path $venv)) {
    Write-Host "Creating $venv ..." -ForegroundColor Green
    python -m venv $venv
} else {
    Write-Host "$venv already exists, reusing it." -ForegroundColor Yellow
}

$py = Join-Path $venv "Scripts\python.exe"
& $py -m pip install --upgrade pip
& $py -m pip install -r (Join-Path $PSScriptRoot "requirements-ml.txt")

# EMBER is not on PyPI. Installed separately so a failure here does not abort everything
# above it -- the anomaly and sequence models do not need it.
Write-Host "`nInstalling EMBER (optional, needed only for PE malware training)..." -ForegroundColor Green
try {
    & $py -m pip install "git+https://github.com/elastic/ember.git"
} catch {
    Write-Host "EMBER install failed. Anomaly + sequence models are unaffected." -ForegroundColor Yellow
    Write-Host "See ml/README.md for the fallback path." -ForegroundColor Yellow
}

Write-Host "`nDone. Activate with:" -ForegroundColor Green
Write-Host "    .venv-ml\Scripts\Activate.ps1"
Write-Host "Matrix itself does NOT need this environment to run."
