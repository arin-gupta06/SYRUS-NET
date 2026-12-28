@echo off
cd /d "%~dp0"
if exist ".venv\Scripts\syrus.exe" (
    ".venv\Scripts\syrus.exe" desktop
) else (
    syrus desktop
)

