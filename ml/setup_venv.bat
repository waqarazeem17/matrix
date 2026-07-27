@echo off
REM Creates the Matrix ML training environment. No Docker, no services, no containers.
REM Run from the repository root:  ml\setup_venv.bat

setlocal
set "REPO=%~dp0.."
set "VENV=%REPO%\.venv-ml"

if not exist "%VENV%" (
    echo Creating %VENV% ...
    python -m venv "%VENV%" || goto :fail
) else (
    echo %VENV% already exists, reusing it.
)

set "PY=%VENV%\Scripts\python.exe"
"%PY%" -m pip install --upgrade pip || goto :fail
"%PY%" -m pip install -r "%~dp0requirements-ml.txt" || goto :fail

echo.
echo Installing EMBER (optional, needed only for PE malware training)...
"%PY%" -m pip install "git+https://github.com/elastic/ember.git"
if errorlevel 1 (
    echo EMBER install failed. Anomaly + sequence models are unaffected.
    echo See ml\README.md for the fallback path.
)

echo.
echo Done. Activate with:
echo     .venv-ml\Scripts\activate
echo Matrix itself does NOT need this environment to run.
exit /b 0

:fail
echo.
echo Setup failed. See the error above.
exit /b 1
