@echo off
setlocal
cd /d "%~dp0"

where npm >nul 2>nul
if errorlevel 1 (
    if exist "D:\Project Work\Node\npm.cmd" (
        set "PATH=D:\Project Work\Node;%PATH%"
    )
)

echo Starting SYRUS-NET (local control plane, LAN/mDNS discovery, Bluetooth/BLE presence)...
if exist ".venv\Scripts\syrus.exe" (
    ".venv\Scripts\syrus.exe" desktop
) else (
    syrus desktop
)
if errorlevel 1 (
    echo.
    echo SYRUS exited with an error. Press any key to close.
    pause >nul
)
endlocal

