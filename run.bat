@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

if exist ".venv\Scripts\pythonw.exe" (
    start "" ".venv\Scripts\pythonw.exe" run_jdmsoft.py
    exit /b 0
)

rem The project source is preferred so this launcher always starts the latest changes.
if exist "dist\JDM Soft.exe" (
    start "" "dist\JDM Soft.exe"
    exit /b 0
)

where uv >nul 2>nul
if not errorlevel 1 (
    start "" uv run --python 3.14 pythonw run_jdmsoft.py
    exit /b 0
)

where pyw >nul 2>nul
if not errorlevel 1 (
    start "" pyw -3 run_jdmsoft.py
    exit /b 0
)

echo.
echo JDM Soft was not found.
echo Build the executable with build.bat or install Python 3.11+.
echo.
pause
exit /b 1
