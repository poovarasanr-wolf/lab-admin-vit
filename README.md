# Lab-Admin(VIT) v2.0 — Complete WinRM Workgroup Package

## Included Files
- `Lab-Admin(VIT)_v2.0.py`: Full Python application source (100% WinRM, zero PsExec, `student`/`Exam`/`Admin` users only, C$-staged popups & timed shutdowns, full-path Kiosk launcher, automatic UAC elevation).
- `Lab-Admin(VIT)_v2.0.iss`: Inno Setup installer script (includes `runas` flag for UAC elevation after setup).
- `config.json`: Default configuration for `172.16.9.2`–`71` and `student` user profile.
- `build_all.bat`: One-click build script to compile `Lab-Admin(VIT).exe` and `Lab-Admin(VIT)_v2.0_Setup.exe`.

Built by **POOVARASAN R — SMARTS LAB (VIT Chennai)**.

## Build Instructions
1. Place `Lab-Admin-VIT1.ico` in the same extracted folder.
2. Run `build_all.bat` (or run PyInstaller + Inno Setup Compiler manually).

## Quick configuration for all client PCs

From the remote commit `4b45797` ("Add quick configuration instructions for client PCs"). Run these on each client PC before using the console:

1. Open PowerShell as Administrator:
   - Press `Win + X` and select "Terminal (Admin)" or "Windows PowerShell (Admin)".
2. Verify the current network profile:
   ```powershell
   Get-NetConnectionProfile
   ```
3. If `NetworkCategory` is `Public`, change it to `Private` (replace `<InterfaceIndex>` with the index shown in the output above):
   ```powershell
   Set-NetConnectionProfile -InterfaceIndex <InterfaceIndex> -NetworkCategory Private
   ```
