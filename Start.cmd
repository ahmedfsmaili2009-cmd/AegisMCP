@echo off
setlocal EnableExtensions DisableDelayedExpansion
pushd "%~dp0" || exit /b 1
set "PYTHONUTF8=1"
set "PYTHONDONTWRITEBYTECODE=1"
set "PYTHONPATH="
set "PYTHONNOUSERSITE=1"
set "PYLAUNCHER_ALLOW_INSTALL="
set "PYTHON_MANAGER_AUTOMATIC_INSTALL=false"
set "VP=.venv\Scripts\python.exe"
:menu
echo.
echo   AegisMCP   /   Local review lab
echo   1   Offline public preview (no installation)
echo   2   First setup and training (internet needed)
echo   3   Train offline again using verified cached logs
echo   4   Open latest private report
echo   5   Run local readiness check
echo   0   Exit
choice /c 123450 /n /m "Choose: "
if errorlevel 6 goto end
if errorlevel 5 goto check
if errorlevel 4 goto last
if errorlevel 3 goto offline
if errorlevel 2 goto setup
start "" "docs\Preview_EN.html"
goto menu
:setup
if exist "%VP%" goto deps
if exist ".venv" goto badenv
for %%P in (python python3 py) do (
  %%P -I -B -c "import sys,struct;sys.exit(0 if (3,12)<=sys.version_info[:2]<=(3,14) and struct.calcsize('P')==8 else 1)" >nul 2>&1
  if not errorlevel 1 (
    %%P -I -B -m venv .venv
    if errorlevel 1 goto badenv
    goto deps
  )
)
for %%V in (3.12 3.13 3.14) do (
  py -%%V -I -B -c "import sys,struct;sys.exit(0 if struct.calcsize('P')==8 else 1)" >nul 2>&1
  if not errorlevel 1 (
    py -%%V -I -B -m venv .venv
    if errorlevel 1 goto badenv
    goto deps
  )
)
echo No supported Python found. Use option 1 or see README.md for manual setup.
goto menu
:deps
"%VP%" -I -B -c "import sys,struct;sys.exit(0 if sys.prefix!=sys.base_prefix and (3,12)<=sys.version_info[:2]<=(3,14) and struct.calcsize('P')==8 else 1)"
if errorlevel 1 goto badenv
"%VP%" -I -B -m pip --isolated install --only-binary=:all: --disable-pip-version-check -r requirements.txt
if errorlevel 1 goto nodeps
"%VP%" -I -B -m pip --isolated install --only-binary=:all: --disable-pip-version-check -r requirements-mcp.txt
if errorlevel 1 echo Optional MCP installation failed. Python fallback is available.
"%VP%" -I -B -X utf8 run.py setup --open
if errorlevel 1 goto error
goto menu
:offline
if not exist "%VP%" goto badenv
"%VP%" -I -B -X utf8 run.py offline --open
if errorlevel 1 goto error
goto menu
:last
if not exist "%VP%" goto badenv
"%VP%" -I -B -X utf8 run.py last
if errorlevel 1 goto error
goto menu
:check
if not exist "%VP%" goto badenv
"%VP%" -I -B -X utf8 run.py check
if errorlevel 1 goto error
goto menu
:nodeps
echo Binary package installation failed. Check internet and Python x64. No source build attempted.
echo See README.md or open the offline preview.
goto menu
:badenv
echo Missing or incompatible .venv. Choose 2 in a fresh writable folder. See README.md.
goto menu
:error
echo Check the error above. Do not bypass verification. Option 1 stays available.
goto menu
:end
popd
endlocal
