# Lab-Admin(VIT) v2.0

A Windows desktop administration console for managing computer labs from one machine. Built around a **pure WinRM remote-execution engine**, it lets a lab administrator deploy files, clean user profiles, block websites, lock down exam PCs, control power states, and audit lab machines across an entire subnet — concurrently, from a single dashboard.

Built by **POOVARASAN R — SMARTS LAB (VIT Chennai)**.

---

## Purpose

Laboratory PCs are typically workgroup machines (not domain-joined) that need to be reset, configured, and monitored between classes. Lab-Admin(VIT) gives an administrator one graphical control panel to perform repetitive maintenance on many machines at once without walking to each desk.

Version 2.0 is the **Pure WinRM Workgroup Edition**:

- All remote execution runs natively over **PowerShell WinRM** using `Negotiate` authentication and Base64 `EncodedCommand` payloads — **no PsExec**, which avoids being blocked by K7 antivirus.
- Only the three active client accounts are supported: **`student`**, **`Exam`**, and **`Admin`** (the legacy `SCOPE1` account was removed).
- GUI actions that must appear on a student's physical desktop (popups, screen lock, kiosk browser, screenshots, app launches) are bridged through transient **interactive scheduled tasks**.
- Credentials can optionally be remembered using the **Windows DPAPI** credential vault (`crypt32.CryptProtectData`), so the password is never stored in plain text for that feature.

> **Security note:** `config.json` intentionally ships with an empty password. Enter the real administrator password at the login prompt; the optional "Remember password on this computer" feature stores it encrypted with DPAPI instead. Never commit real credentials to this repository. See [Credentials & configuration](#credentials--configuration).

---

## Features

The dashboard exposes eleven tabbed tool groups plus a login gate and target discovery:

| Tab | What it does |
| --- | --- |
| 📁 **Deploy** | Copy a local file or folder to every client over an administrative SMB share using `robocopy`. |
| 🧹 **Cleaner** | Wipe selected profile folders (Desktop, Documents, Downloads, Pictures, Music, Videos), clean root files, user `%TEMP%`, `C:\Windows\Temp`, and the Recycle Bin for a chosen user profile. Includes a quick "temp-only" clean. |
| 🌐 **Blocker** | Push a custom `hosts` file to block or unblock sites, with built-in *Block All* / *Unblock All* presets, single-domain add/remove, and a DNS flush. |
| 🗑️ **Delete** | Delete a specified file or folder path on all clients. |
| 🎮 **Control** | Send an un-ignorable desktop popup, kill a remote process, lock screens, force logoff, run `gpupdate /force`, and flush DNS. |
| 🔒 **Exam** | Disable/enable USB storage, silently run scripts or installers (`.bat`, `.cmd`, `.ps1`, `.crt`, `.exe`, `.msi`), launch apps interactively, launch/close a Chrome or Edge **kiosk** pinned to an exam URL, block/restore internet via firewall rules, and export a hardware inventory CSV. |
| 💾 **Disk** | Query free/total space on each `C:` drive and flag machines with less than 10 GB free. |
| ⚡ **Power** | Send **Wake-on-LAN** magic packets, reboot, shut down, force logoff, or schedule a timed shutdown with an interactive warning popup and an emergency abort option. |
| 📊 **Scanner** | Ping-scan all targets, record online/offline status, and cache MAC addresses (used by Wake-on-LAN). |
| 🔲 **Grid** | Interactive visual lab map with per-PC color status, auto-heartbeat (30 s), and per-machine actions (RDP, screenshot, C$ share, ping, WoL, kill process, lock, logoff, reboot, shutdown). |
| ⏰ **Scheduler** | Up to 10 timed routines (WoL, profile cleanup, screen lock, force logoff, remote shutdown, popup message) with custom messages and per-schedule enable switches. |

Additional cross-cutting behavior:

- **Concurrent execution** — tasks fan out over `ThreadPoolExecutor` (up to 15 workers) with a pre-scan, confirmation prompt, live progress bar, and an abortable "STOP / RESET" button.
- **Target discovery** — either an IP octet range (e.g. `172.16.9.2`–`172.16.9.71`) or a `PCs.txt` file of hostnames, with an optional "target only online PCs" filter.
- **Authentication gate** — a modal administrator login verifies credentials locally first, then against live lab PCs via WinRM if they differ.
- **Audit log** — every action is written to the on-screen terminal and can be saved to a timestamped `.txt` file.
- **Crash logging** — uncaught exceptions in the main thread or worker threads are written to `CrashLog_<timestamp>.txt`.

---

## Tech stack

- **Language:** Python 3 (Windows-only; uses Windows-specific APIs)
- **GUI:** `customtkinter` (built on Tkinter) — dark theme, blue accent, tabbed dashboard
- **Remote management:** PowerShell **WinRM** (`Invoke-Command`, `Negotiate` auth, Base64 `EncodedCommand`), SMB administrative shares (`net use`, `robocopy`, `C$`), Windows Scheduled Tasks for interactive desktop sessions
- **Windows integration:** `ctypes` + DPAPI for the credential vault, UAC elevation via `ShellExecuteW` (`Verb=RunAs`), `Win32_ComputerSystem` / CIM queries, firewall rules, hosts file, `shutdown.exe`
- **Standard library:** `concurrent.futures`, `threading`, `socket`, `subprocess`, `base64`, `csv`, `json`, `re`, `datetime`
- **Packaging:** **PyInstaller** (`--onefile --windowed --uac-admin`) → single EXE; **Inno Setup** (`.iss`) → `Setup.exe` installer with LZMA2 compression
- **Icon:** `Lab-Admin-VIT1.ico`

---

## Folder structure

```
Lab-Admin(VIT)_v2.0/
├── Lab-Admin(VIT)_v2.0.py        # Main application: GUI, WinRM engine, task workers, scheduler
├── Lab-Admin(VIT)_v2.0.iss       # Inno Setup script for the Windows installer
├── config.json                   # Default settings (targets, paths, schedules, example credentials)
├── Lab-Admin-VIT1.ico            # Application / installer icon
├── README.md                     # This documentation
├── .gitignore                    # Excludes build output, binaries, Python caches and secrets
├── build/                        # PyInstaller intermediate files (generated, ignored)
├── dist/                         # PyInstaller EXE output (generated, ignored)
├── exe/                          # Copied standalone EXE (generated, ignored)
├── Output/                       # Inno Setup installer output (generated, ignored)
└── installer EXE/                # Distributed installer copy (generated, ignored)
```

Runtime-generated data (not part of the source tree) is written next to the EXE or under `%APPDATA%\LabAdminVIT`:

- `config.json` — user settings (installed builds copy the shipped defaults into `%APPDATA%\LabAdminVIT\config.json` on first run)
- `credentials.dat` — DPAPI-encrypted remembered password
- `Screenshots/` — captured client desktops
- `CrashLog_*.txt` — crash diagnostics
- `PCs.txt` — optional user-supplied hostname list

---

## Setup & usage
 QUICK CONFIGURATION for All Client PCs:
   1. Open PowerShell as Administrator:
      - Press Win + X and select "Terminal (Admin)" or "Windows PowerShell (Admin)".

   2. Verify the current network profile:
         Get-NetConnectionProfile

   * If NetworkCategory is set to "Public", change it to "Private" (replace <InterfaceIndex> with the index shown in the output above):
        
        Set-NetConnectionProfile -InterfaceIndex <InterfaceIndex> -NetworkCategory Private


### 1. Prerequisites

- **Windows** (the app uses Windows-only APIs: WinRM, DPAPI, `robocopy`, `net use`, scheduled tasks, UAC).
- **Python 3.x** with `pip` (only needed to run from source or rebuild the EXE).
- Administrator access on the lab PCs you want to manage.

### 2. Install dependencies

```powershell
pip install customtkinter pyinstaller
```

### 3. Run from source

```powershell
python "Lab-Admin(VIT)_v2.0.py"
```

On startup, log in with the administrator username/password configured in `config.json`. If the credentials differ, the app validates them against reachable lab PCs over WinRM.

### 4. Prepare the lab environment

1. Click **🔧 Setup Local WinRM** in the dashboard. This sets the local machine's `TrustedHosts = '*'`, starts the WinRM service, and triggers a UAC prompt if the app is not already elevated.
2. Ensure WinRM is enabled on the client PCs and that the configured administrator account works there.
3. Choose a target mode:
   - **IP Octet Range** — set the subnet prefix and start/end octets (defaults: `172.16.9.` / `2`–`71`).
   - **PCs.txt File (Hostnames)** — point to a text file with one hostname or IP per line (lines starting with `#` are ignored).
4. Optionally enable **⚡ Target ONLY Online PCs** and run a scan first (Scanner or Grid tab) so tasks skip offline machines.

### 5. Running tasks

1. Open the tab for the operation you want.
2. Fill in the required fields (source/destination paths, message, process name, URL, etc.).
3. Click the action button. The app pre-scans targets, asks for confirmation, then executes concurrently.
4. Watch the **Execution Terminal** for per-machine results, and use **🛑 STOP / RESET** to abort.
5. Use **💾 Save Audit Log** to export the terminal output to a timestamped text file.

### 6. Scheduled tasks

In the **⏰ Scheduler** tab, configure up to 10 routines with a task type, hour/minute/AM-PM, and popup message, tick **Enable**, then click **💾 SAVE SCHEDULER SETTINGS**. A background daemon checks every 15 seconds and triggers enabled routines at the configured minute.

### 7. Build the standalone EXE

```powershell
pyinstaller --noconfirm --onefile --windowed --uac-admin --name "Lab-Admin (VIT)" "Lab-Admin(VIT)_v2.0.py"
```

The executable is written to `dist\Lab-Admin (VIT).exe`. The `--uac-admin` flag embeds a manifest that requests administrator privileges on launch.

### 8. Build the installer

1. Install [Inno Setup](https://jrsoftware.org/isinfo.php).
2. Open `Lab-Admin(VIT)_v2.0.iss` in the Inno Setup Compiler and compile it (or run `ISCC "Lab-Admin(VIT)_v2.0.iss"`).
3. The installer `Lab-Admin(VIT)_v2.0_Setup.exe` is produced in the `Output\` directory. It installs the EXE, icon, and default `config.json` into Program Files and optionally creates Start Menu / desktop shortcuts.

---

## Credentials & configuration

`config.json` stores the application defaults: login credentials, target selection, deployment/cleanup paths, popup text, kiosk URL/browser, installer switches, and the 10 scheduler rows. In installed builds the active copy lives at `%APPDATA%\LabAdminVIT\config.json`.

- The file ships with `"pass": ""` — no plaintext secret is stored in the repository. Enter the real password at the login prompt, or use the **Remember password on this computer** checkbox, which stores it encrypted with DPAPI in `credentials.dat` (a git-ignored file) instead.
- `TrustedHosts = '*'` is convenient for workgroups but broad by design. Restrict it on networks where that is acceptable.

---

## Disclaimer

This is an administrative tool intended for managed, authorized lab environments only. It can delete files, terminate processes, lock and shut down machines, and change hostnames/firewall rules. Use it only on systems you are authorized to administer.
