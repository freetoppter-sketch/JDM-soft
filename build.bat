@echo off
chcp 65001 >nul
setlocal EnableExtensions
cd /d "%~dp0"

set "PY=.venv\Scripts\python.exe"

if exist "%PY%" goto venv_ready

echo [1/4] Creating virtual environment...
where uv >nul 2>nul
if not errorlevel 1 (
    uv venv --python 3.14 .venv
    if errorlevel 1 goto fail
    goto venv_ready
)

where py >nul 2>nul
if not errorlevel 1 (
    py -3 -m venv .venv
    if errorlevel 1 goto fail
    goto venv_ready
)

python -m venv .venv
if errorlevel 1 goto fail

:venv_ready
echo [2/4] Checking PyInstaller...
"%PY%" -c "import PyInstaller" >nul 2>nul
if not errorlevel 1 goto have_pyinstaller

where uv >nul 2>nul
if not errorlevel 1 (
    uv pip install --python "%PY%" pyinstaller
) else (
    "%PY%" -m pip install --upgrade pip
    "%PY%" -m pip install pyinstaller
)
if errorlevel 1 goto fail

:have_pyinstaller
echo [3/4] Generating the application icon if needed...
if not exist "jdmsoft\ui\favicon.ico" (
    "%PY%" tools\make_icon.py
    if errorlevel 1 goto fail
)

echo [4/4] Building the executable...
"%PY%" -m PyInstaller --noconfirm --clean --onefile --windowed ^
    --name "JDM Soft" ^
    --icon "jdmsoft\ui\favicon.ico" ^
    --add-data "jdmsoft\ui;jdmsoft\ui" ^
    --add-data "jdmsoft\signatures;jdmsoft\signatures" ^
    run_jdmsoft.py
if errorlevel 1 goto fail

echo.
echo Done: dist\JDM Soft.exe
echo Test: .venv\Scripts\python.exe tests\exe_test.py
exit /b 0

:fail
echo.
echo Build failed.
pause
exit /b 1
