@echo off
:: Batch file to run packet capture test as Administrator

echo ============================================================
echo PACKET CAPTURE TEST - REQUIRES ADMINISTRATOR
echo ============================================================
echo.

:: Check for admin privileges
net session >nul 2>&1
if %errorLevel% == 0 (
    echo [OK] Running as Administrator
    echo.
    echo Starting Python test script...
    echo.
    python final_capture_test.py
) else (
    echo [ERROR] Not running as Administrator
    echo.
    echo INSTRUCTIONS:
    echo 1. Right-click on this file: RUN_AS_ADMIN.bat
    echo 2. Select "Run as administrator"
    echo 3. Click "Yes" on the UAC prompt
    echo.
    pause
)
