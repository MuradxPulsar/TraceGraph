$ErrorActionPreference = "Stop"

# One-command launcher for TraceGraph by CaspCore (Dissect FastAPI Engine + UI)
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $repoRoot

$pyExe = Join-Path $repoRoot "engine\.venv\Scripts\python.exe"
if (-not (Test-Path $pyExe)) {
  Write-Host "Python engine venv not found. Creating engine\.venv..." -ForegroundColor Cyan
  if (Get-Command uv -ErrorAction SilentlyContinue) {
    uv venv engine\.venv
  } else {
    python -m venv engine\.venv
  }
  & $pyExe -m pip install -e ".\engine[dev]"
}

if (-not (Test-Path (Join-Path $repoRoot "node_modules"))) {
  Write-Host "Installing frontend dependencies..." -ForegroundColor Cyan
  npm install
}

$port = 49165
$token = [guid]::NewGuid().ToString("N")
$dbPath = Join-Path $env:TEMP "tracegraph-caspcore.db"

$env:PYTHONPATH = Join-Path $repoRoot "engine"
$env:PYTHONUTF8 = "1"

Write-Host "Starting TraceGraph by CaspCore Forensic Engine (127.0.0.1:$port)..." -ForegroundColor Cyan
$engineProc = Start-Process -FilePath $pyExe `
  -ArgumentList "-m","tracegraph_engine","--port","$port","--token","$token","--db",$dbPath `
  -WindowStyle Hidden -PassThru

try {
  $ready = $false
  for ($i = 0; $i -lt 40; $i++) {
    try {
      $res = Invoke-RestMethod -Uri "http://127.0.0.1:$port/api/health" -TimeoutSec 2
      if ($res.status -eq "ok") { $ready = $true; break }
    } catch {}
    Start-Sleep -Milliseconds 250
  }
  if (-not $ready) {
    throw "Forensic engine failed to start on 127.0.0.1:$port"
  }

  $env:VITE_ENGINE_URL = "http://127.0.0.1:$port"
  $env:VITE_ENGINE_TOKEN = $token
  Write-Host "TraceGraph by CaspCore is ready at http://127.0.0.1:1420/" -ForegroundColor Green
  Write-Host "Press Ctrl+C to stop both UI and engine cleanly." -ForegroundColor DarkGray
  npx vite --host 127.0.0.1 --port 1420 --strictPort
} finally {
  if ($engineProc -and -not $engineProc.HasExited) {
    & cmd /c "taskkill /T /F /PID $($engineProc.Id)" | Out-Null
  }
}
