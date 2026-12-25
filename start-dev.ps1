# TokenForge — 1-Command Local Launcher (Windows PowerShell)
# Serves both the OpenAI Data Plane (/v1/*), Control Plane (/api/v1/*),
# and the built 6-View React Command Center on http://127.0.0.1:8080

param(
    [switch]$DevFrontend,
    [int]$Port = 8080
)

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$BackendDir = Join-Path $Root "backend"
$WebDir = Join-Path $Root "web"
$DistDir = Join-Path $WebDir "dist"

Write-Host "=== TokenForge Sovereign MaaS/TaaS Platform ===" -ForegroundColor Cyan

# Check Ollama local status
try {
    $tags = Invoke-RestMethod -Uri "http://127.0.0.1:11434/api/tags" -TimeoutSec 2
    $names = ($tags.models | ForEach-Object { $_.name }) -join ", "
    Write-Host "[OK] Local Ollama detected: $names" -ForegroundColor Green
} catch {
    Write-Host "[WARN] Local Ollama not reachable on :11434 (Fast Mock Engine & fallback active)" -ForegroundColor Yellow
}

if (-not $DevFrontend -and -not (Test-Path (Join-Path $DistDir "index.html"))) {
    Write-Host "Building React Command Center (web/dist)..." -ForegroundColor Cyan
    Push-Location $WebDir
    npm run build
    Pop-Location
}

$env:PYTHONPATH = Join-Path $BackendDir "src"
$env:TOKENFORGE_DATA_DIR = Join-Path $Root "data"
$env:TOKENFORGE_WEB_DIST = $DistDir

if ($DevFrontend) {
    Write-Host "Starting FastAPI backend on http://127.0.0.1:$Port and Vite dev server on http://127.0.0.1:5173 ..." -ForegroundColor Green
    Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$WebDir'; npm run dev"
} else {
    Write-Host "Serving TokenForge Command Center + API at http://127.0.0.1:$Port" -ForegroundColor Green
}

Push-Location $BackendDir
python -m uvicorn tokenforge.interfaces.http.app:app --host 127.0.0.1 --port $Port
Pop-Location
