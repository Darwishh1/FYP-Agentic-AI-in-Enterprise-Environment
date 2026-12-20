@echo off
cd /d "%~dp0"
"fyp_env\Scripts\python.exe" research_dashboard.py --open
if errorlevel 1 pause
