@echo off
REM Build matrix.exe into the repository root.
REM
REM    build.bat
REM
REM Needs PyInstaller in the same environment as the Matrix dependencies:
REM    pip install pyinstaller
REM
REM The ML libraries are NOT bundled -- inference runs in .venv-ml as a child process, so
REM bundling them would add hundreds of MB of code that never runs in this process.

setlocal
cd /d "%~dp0"

python -m PyInstaller --noconfirm --clean matrix.spec || goto :fail
copy /y "dist\matrix.exe" "matrix.exe" >nul || goto :fail

echo.
echo Built matrix.exe
for %%F in (matrix.exe) do echo   size: %%~zF bytes
echo.
echo Run it and it will register itself to start with Windows, sit in the tray,
echo and serve the dashboard on http://127.0.0.1:8787
exit /b 0

:fail
echo.
echo Build failed. See the output above.
exit /b 1
