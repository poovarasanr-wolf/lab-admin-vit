@echo off
cd /d "%~dp0"
echo ========================================================
echo   Building Lab-Admin(VIT) v2.0 EXE + Setup Installer
echo ========================================================

if exist "build" rmdir /s /q "build"
if exist "dist" rmdir /s /q "dist"
if exist "Output" rmdir /s /q "Output"

pyinstaller --noconfirm --onefile --windowed --uac-admin --icon="Lab-Admin-VIT1.ico" --collect-all customtkinter --name "Lab-Admin(VIT)" "Lab-Admin(VIT)_v2.0.py"
if %errorlevel% neq 0 (
    echo [ERROR] PyInstaller build failed!
    pause
    exit /b 1
)

set "ISCC=%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
if not exist "%ISCC%" set "ISCC=%ProgramFiles%\Inno Setup 6\ISCC.exe"
if not exist "%ISCC%" set "ISCC=%ProgramFiles(x86)%\Inno Setup 7\ISCC.exe"
if not exist "%ISCC%" set "ISCC=%ProgramFiles%\Inno Setup 7\ISCC.exe"

if exist "%ISCC%" (
    "%ISCC%" "Lab-Admin(VIT)_v2.0.iss"
    echo ========================================================
    echo   BUILD COMPLETE!
    echo   Standalone EXE : dist\Lab-Admin(VIT).exe
    echo   Setup Installer: Output\Lab-Admin(VIT)_v2.0_Setup.exe
    echo ========================================================
) else (
    echo [INFO] Standalone EXE created at: dist\Lab-Admin(VIT).exe
    echo [WARN] Open Lab-Admin(VIT)_v2.0.iss in Inno Setup Compiler and press F9.
)
pause
