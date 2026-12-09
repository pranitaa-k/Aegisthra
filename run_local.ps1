$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$BackendDir = Join-Path $RootDir "backend"
$FrontendDir = Join-Path $RootDir "frontend"
$VenvPython = Join-Path $BackendDir ".venv\Scripts\python.exe"
$EnvFile = Join-Path $BackendDir ".env"
$EnvExample = Join-Path $RootDir ".env.example"

if (-not (Test-Path $VenvPython)) {
    Write-Error "Backend virtual environment not found at $VenvPython. Run 'python -m venv backend\.venv' and install backend\requirements.txt first."
    exit 1
}

if (-not (Test-Path $EnvFile)) {
    if (Test-Path $EnvExample) {
        Copy-Item $EnvExample $EnvFile
        Write-Host "Created backend\.env from .env.example (update AEGISTHRA_OPERATOR_KEY inside it)." -ForegroundColor Yellow
    } else {
        Write-Error "Missing backend\.env file."
        exit 1
    }
}

Write-Host "Applying database migrations..." -ForegroundColor Cyan
Push-Location $BackendDir
try {
    & $VenvPython -m alembic upgrade head
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Pop-Location
}

Write-Host "Starting Aegisthra Backend (http://127.0.0.1:8000) and Frontend (http://127.0.0.1:5173) in one terminal..." -ForegroundColor Green
Write-Host "Press Ctrl+C to stop both servers." -ForegroundColor DarkGray

$BackendProc = Start-Process -FilePath $VenvPython `
    -ArgumentList "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000" `
    -WorkingDirectory $BackendDir `
    -NoNewWindow `
    -PassThru

try {
    Push-Location $FrontendDir
    try {
        npm run dev -- --host 127.0.0.1 --port 5173
    } finally {
        Pop-Location
    }
} finally {
    if ($BackendProc -and -not $BackendProc.HasExited) {
        Write-Host "`nStopping backend process ($($BackendProc.Id))..." -ForegroundColor Yellow
        cmd /c "taskkill /PID $($BackendProc.Id) /T /F >nul 2>&1"
    }
}
