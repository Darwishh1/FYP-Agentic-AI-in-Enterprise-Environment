# One command to bring ACME up and open the Enterprise Console.
#   powershell -ExecutionPolicy Bypass -File scripts\start_demo.ps1
# Add -Reset to wipe the company back to the clean seed first.
param([switch]$Reset)
Set-Location (Split-Path $PSScriptRoot -Parent)

docker info *> $null
if ($LASTEXITCODE -ne 0) {
  Write-Host "Docker is not running. Open Docker Desktop, wait for 'Engine running', then rerun." -ForegroundColor Red
  exit 1
}
Write-Host "Starting the ACME database (local Supabase)..." -ForegroundColor Cyan
npx --yes supabase start
if ($Reset) {
  Write-Host "Resetting ACME to the clean seed..." -ForegroundColor Cyan
  npx --yes supabase db reset
}
Write-Host "Issuing per-agent database logins..." -ForegroundColor Cyan
.\fyp_env\Scripts\python.exe scripts\setup_db_roles.py
if ($LASTEXITCODE -ne 0) { Write-Host "Database login setup failed (see above)." -ForegroundColor Red; exit 1 }
Write-Host "Opening the Enterprise Console at http://127.0.0.1:8200/console (Ctrl+C here to stop)" -ForegroundColor Green
Start-Process "http://127.0.0.1:8200/console"
.\fyp_env\Scripts\python.exe incident_lab.py
