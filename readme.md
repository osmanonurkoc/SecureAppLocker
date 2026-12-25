<div align="center">

<img title="" src="/Assets/banner.png" alt="SecureAppLocker" width="860" />

A lightweight, **fail-secure** system-level application locker for Windows built with **WinUI 3** and a background NT Service (`SYSTEM`). Lock Win32, portable, and Microsoft Store apps behind a master password or hardware USB key.

[![Release](https://img.shields.io/github/v/release/osmanonurkoc/SecureAppLocker?style=flat&color=d99a00&labelColor=1b1b1b)](https://github.com/osmanonurkoc/SecureAppLocker/releases)
[![Downloads](https://img.shields.io/github/downloads/osmanonurkoc/SecureAppLocker/total?style=flat&color=d99a00&labelColor=1b1b1b)](https://github.com/osmanonurkoc/SecureAppLocker/releases)
[![Windows 10 and 11](https://img.shields.io/badge/Windows-10%20%7C%2011-d99a00?style=flat&labelColor=1b1b1b)](#setup)
[![.NET 10](https://img.shields.io/badge/.NET-10-d99a00?style=flat&labelColor=1b1b1b&logo=dotnet&logoColor=white)](#how-it-works)
[![WinUI 3](https://img.shields.io/badge/WinUI-3-d99a00?style=flat&labelColor=1b1b1b)](#screenshots)
[![MIT](https://img.shields.io/badge/license-MIT-d99a00?style=flat&labelColor=1b1b1b)](LICENSE)

<a href="https://github.com/osmanonurkoc/SecureAppLocker/releases/latest"><img title="" src="/Assets/download.png" alt="Download the latest release" height="58" /></a>

[What it protects against](#what-it-protects-against) · [Screenshots](#screenshots) · [Features](#features) · [Setup](#setup) · [How it works](#how-it-works) · [Translations](#translations)

<br>

<img title="" src="/Assets/screenshots/Password_Prompt.png" alt="Password prompt shown when opening a locked application" width="446" />

</div>

---

## What it protects against

SecureAppLocker enforces application locking at the system level, though its security boundaries depend on Windows account privileges.

| Who is at the PC                                        | How well it holds                                                                                                                                                                                                                                                                                    |
| ------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Standard Windows account**                            | Virtually unbreakable. The core watchdog runs as a Windows NT Service under `SYSTEM` (cannot be stopped, paused, or killed), and config/password files are protected with strict ACLs so standard users cannot read, modify, or delete them.                                                         |
| **Local administrator**                                 | Windows grants local admins full control. While forcefully killing the background service (e.g., via Task Manager) triggers a protective BSOD, an admin can still stop it gracefully via the NT Service Control Manager (`services.msc`), edit the registry, or take ownership of the config folder. |
| **Local administrator, with System Tools Hardening on** | Closes those graceful bypass routes by placing Command Prompt, PowerShell, Windows Terminal, Registry Editor, MMC (`services.msc`), System Configuration (`msconfig`), and Task Manager behind the master password. Booting Windows into **Safe Mode** remains the only viable bypass.               |

*(Standard Control Panel removal is separately protected by an independent, SHA-1 hashed uninstall password set during installation. Critical Windows processes such as `explorer.exe`, `dwm.exe`, `lsass.exe`, and `svchost.exe` are permanently excluded so the OS shell cannot be accidentally locked.)*

| Good for                                                                    | Not made for                                                                     |
| --------------------------------------------------------------------------- | -------------------------------------------------------------------------------- |
| Parental controls (strongest with a Standard Windows account for the child) | Corporate or enterprise endpoint security                                        |
| Privacy from roommates, friends, or family on a shared PC                   | Defending highly sensitive or financial data from dedicated IT experts           |
| Personal productivity (blocking distracting apps)                           | Disk or file encryption (locks app execution and windows, not raw files on disk) |

---

## Screenshots

| Apps                                                                                                                                           | App Picker                                                                                                                                                      | Protection                                                                                                                                                |
|:----------------------------------------------------------------------------------------------------------------------------------------------:|:---------------------------------------------------------------------------------------------------------------------------------------------------------------:|:---------------------------------------------------------------------------------------------------------------------------------------------------------:|
| <img title="" src="/Assets/screenshots/Tab_Apps.png" alt="Blocked apps list with search, app icons, lock mode toggles, and enable switches" /> | <img title="" src="\Assets\screenshots\Start_Menu_App_Selector.png" alt="Categorized Start Menu picker showing running and Microsoft Store apps with badges" /> | <img title="" src="/Assets/screenshots/Tab_Protection.png" alt="Master switch, temporary pause, System Hardening, lock policies, and lockout settings" /> |
| **USB Keys**                                                                                                                                   | **Backup &amp; Logs**                                                                                                                                           | **Trusted Exceptions**                                                                                                                                    |
| <img title="" src="/Assets/screenshots/Tab_USB_Keys.png" alt="Registered USB hardware keys and USB removal policy" />                          | <img title="" src="/Assets/screenshots/Tab_Backup_Logs.png" alt="JSON backup export/import, automatic audit.log retention, and manual log clearing" />          | <img title="" src="/Assets/screenshots/Trusted_Exceptions.png" alt="Audit logs and wildcard trusted exception editor" />                                  |
| **System Tray**                                                                                                                                | **Masked Notification**                                                                                                                                         | **Language**                                                                                                                                              |
| <img title="" src="/Assets/screenshots/System_Tray_Icons.png" alt="System tray companion menu with live protection status and Lock Now" />     | <img title="" src="/Assets/screenshots/Masked_Notifications.png" alt="Privacy-masked Windows alert shown when Background-Safe mode hides an app popup" />       | <img title="" src="/Assets/screenshots/Tab_Language.png" alt="Live multi-language switcher and community translation reload" />                           |

All Manager tabs and UI views are in [`screenshots/`](screenshots/).

---

## Features

### Per-app lock modes

Choose how each application is protected individually in the **Apps** tab:

| Mode                         | How it works                                                                                                                                                                             | Best for                                                      |
| ---------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------- |
| **Strict (Process)**         | Terminates the app immediately on launch until the master password is verified, then relaunches it.                                                                                      | Browsers, games, admin tools, and maximum privacy.            |
| **Background-Safe (Window)** | Keeps startup and tray apps running in the background while cloaking their windows (invisible, click-through, removed from taskbar and `Alt+Tab`) and hiding custom notification popups. | Messaging, mail, and tray apps (WhatsApp, Telegram, Discord). |

- **Masked Notification Alerts:** When Background-Safe mode hides an app's custom popup, SecureAppLocker can show a privacy-masked Windows alert (with unread count) without exposing message content. Clicking it opens the password prompt. Toggleable in **Protection**.
- **Orphan Window Recovery:** Cloaked window state is saved to `cloaked_state.json`, so if the UI companion restarts unexpectedly, hidden windows are cleanly adopted or restored.
- **UIPI Safety Fallback:** If an elevated (Admin) Window-mode app cannot be hidden from user space due to Windows UIPI, the `SYSTEM` service automatically falls back to terminating it and triggering the password prompt.

### App discovery & Microsoft Store support

- **Categorized App Picker & Instant Search:** **Select from Start Menu...** groups apps into **All Apps**, **Running** (with live count and `Running` badges), and **Start Menu** tabs with search and multi-select—or use **Browse & Add Executable...** for any `.exe`. The blocked list supports instant search by filename, product name, or package name.
- **Microsoft Store (UWP / MSIX) Support:** Installed Store and WinUI apps appear alongside Win32 apps with a **Store** badge and package icons. Rules match by `PackageFamilyName` so Store and Win32 editions (such as Spotify or Telegram) do not collide, support both `ApplicationFrameHost.exe` and WebView2-hosted apps, and relaunch via `explorer.exe shell:AppsFolder\<AUMID>` after unlocking.
- **Real App Icons:** Displays native Win32 and Store icons, resolving updated or portable executable paths automatically via a lightweight `icon-paths.json` cache.

### Locking, unlocking & policies

- **App-Specific & Global Unlock:** Unlock a single app or all protected apps for a custom duration (e.g., 5, 15, or 60 minutes), or set `0` for instant single-launch unlocking.
- **Master Switch & Temporary Pause (Auto-Rearm):** Toggle all locks globally or pause protection for **5, 15, 30, or 60 minutes**. The service owns the countdown, so protection re-arms automatically even if Manager is closed.
- **System Tray Companion:** Shows live protection status (active, disabled, pause/global-unlock countdown, or connected USB key label) directly from the tray, with quick **Open Manager** and **Lock Now** actions.
- **Independent Lock Policies:** Configure separate behavior for already-open **Strict-mode** apps across three triggers:
  - Tray **Lock Now** (*Protection* tab)
  - **Windows Lock Screen** (<kbd>Win</kbd> + <kbd>L</kbd>, via WTS session monitoring, *Protection* tab)
  - **USB Key Removal** (*USB Keys* tab)
    Each trigger independently lets you **Keep open apps (block new launches only)**, **Close System Hardening tools only (Recommended)**, or **Close all Strict-mode apps**.
- **Session-Preserving Routine Transitions:** Auto-Rearm, **Resume Now**, toggling the Master Switch, and saving settings always keep already-open Strict apps and their active child processes running while blocking new launches. Background-Safe windows hide immediately on every lock event.
- **Prompt Convenience:** Optional **Auto-Unlock on Password Match** (no Enter needed), a **Run as Administrator** checkbox inside the prompt, and a live **Caps Lock** warning indicator.
- **Context Menu "Trusted Run":** Right-click any `.exe` and select **Run via SecureAppLocker** to launch it with temporary, one-time Parent Immunity (standard or elevated) that expires as soon as the app exits.

### Hardware USB key

Register one or more USB drives as physical unlock keys. While an authorized drive is plugged in, password prompts are bypassed; unplugging it immediately clears all unlock caches and applies your configured USB removal policy.

Each drive stores a hidden 256-bit `.salkeys` entry bound to its Volume GUID and storage Hardware ID, allowing a single USB drive to unlock multiple PCs without overwriting other machines' keys. Legacy `.salkey` drives remain supported.

### Against workarounds

| Attempt                             | What happens                                                                                                                                                                                                                                                    |
| ----------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Renaming the `.exe`**             | Win32 rules verify `OriginalFilename` and `ProductName` from file metadata; Store apps match by `PackageFamilyName`.                                                                                                                                            |
| **Guessing the password**           | Configurable **Failed Attempt Lockout** (`3–20` attempts, `1–60` minutes) blocks verification in both the password prompt and Manager, and persists across restarts.                                                                                            |
| **Force-closing the UI prompt**     | The **UI Companion Watchdog** automatically relaunches `SecureAppLocker.UI` in the active session. While unavailable, Strict apps stay blocked in *Lockdown Mode* and Window-mode rules fall back to process termination.                                       |
| **Force-killing the service**       | Forcefully terminating the `SYSTEM` service (e.g., via Task Manager) triggers a protective BSOD, while graceful service stops via `services.msc` are blocked when System Tools Hardening is enabled. Normal shutdowns and authorized uninstalls are unaffected. |
| **Spawning from another app**       | **NTDLL parent-child validation** traces the process tree: launches from unlocked or trusted parents pass seamlessly; unauthorized background calls are silently blocked and logged.                                                                            |
| **Using Windows admin tools**       | **System Tools Hardening** locks `cmd`, `powershell`, `pwsh`, `WindowsTerminal`/`wt`, `wscript`, `cscript`, `regedit`, `mmc`, `net`, `wmic`, `msconfig`, and `taskmgr`.                                                                                         |
| **Uninstalling without permission** | Setup requires the independent SHA-1 hashed uninstall password created during installation.                                                                                                                                                                     |

<details>
<summary>Trusted exceptions, wildcards &amp; activity logs</summary>

- **Blocked Ghost Processes:** When another program invokes a locked tool in the background (for example, a browser extension calling `cmd.exe`), the service blocks it silently and records it in **Audit Logs** instead of interrupting you with a prompt. From there you can click **Trust Parent**, **Trust Command**, **Ignore**, or **Clear All**.
- **Wildcard (`*`) Rules & Continuity:** Trusted parent and command rules support `*` wildcards converted to regex—for example, `VSCodeUserSetup-*.tmp` covers every future installer version such as `VSCodeUserSetup-x64-1.132.0.tmp`. Active Trusted Run trees and multi-level trusted parent chains survive lock transitions.
- **Activity Logging & Auto-Cleanup:** Toggle file activity logging (`audit.log`) in **Backup & Logs**, open it directly with **Open Audit Log**, set automatic retention (*Never*, *7*, *14*, *30 [Recommended]*, or *90 days*—pruned at startup, every 6 hours, and when settings change), or wipe it manually with **Clear Log**.

</details>

<details>
<summary>Backup, recovery, UI &amp; languages</summary>

- **Portable JSON Backup:** Export and import protected apps (including Store rules and lock modes), System Hardening state, trusted exceptions, lock policies, lockout settings, masked alerts, and log retention using **Merge** or **Replace All**. Passwords, recovery keys, and USB keys are never exported.
- **Offline Recovery:** Generates a locally encrypted DPAPI recovery key so you can reset your master password without internet access.
- **WinUI 3 Settings-Style Dashboard:** Windows 11 interface with Mica backdrop, Fluent navigation icons, split navigation (`Apps`, `Protection`, `USB Keys`, `Password`, `Backup & Logs`, `Audit Logs`, `Language`, `About`), and built-in GitHub Releases update checks.
- **Live Multi-Language Support:** Switch the interface language for both Manager and the password prompt live from the **Language** tab using external single-file JSON translations. Missing keys automatically fall back to English.

</details>

---

## Setup

**Requirements:** Windows 10 (1809 or later; 2004 / build 19041+ for Microsoft Store app discovery) or Windows 11, and local administrator rights to install the service.

1. Download the installer from the [latest release](https://github.com/osmanonurkoc/SecureAppLocker/releases/latest).
2. Run setup and set an **Uninstall Password**. Keep it safe—it is required to uninstall SecureAppLocker.
3. Open **SecureAppLocker Manager** from the Start menu and sign in with the default master password `1234`.
4. Change the master password immediately in **Password**—doing so automatically generates your offline DPAPI **Recovery Key**, which you should save somewhere safe.
5. Add apps with **Select from Start Menu...** or **Browse & Add Executable...**, pick **Strict** or **Background-Safe** per app, and click **Save Configuration**.

> [!IMPORTANT]
> Anyone who reads this page knows the default password (`1234`). Change it immediately before relying on the locks.

> [!NOTE]
> **Upgrading from an earlier version:** Running the newer installer over an existing installation preserves your master password, rules, and settings. Legacy rules whose executable path is inside `C:\Program Files\WindowsApps\` automatically upgrade to Store rules when Manager opens—click **Save Configuration** once to persist them.

---

## How it works

Windows enforces **Session 0 Isolation** between background services and user desktops, so SecureAppLocker splits its architecture across two components communicating over session-independent **Named Pipes**:

1. **The Watchdog (`SecureAppLocker.Service`):** Runs silently as `SYSTEM` in Session 0. Monitors processes at an adjustable micro-polling interval (`50–2000 ms`) with cached metadata, enforces lock policies and `SafePID` / immunity resets on state changes, tracks WTS session locks and USB drives, maintains `audit.log`, and keeps the UI companion running.
2. **The UI Companion (`SecureAppLocker.UI`):** Runs in your interactive desktop session. Displays the WinUI 3 password prompt, manages the system tray status and masked notifications, runs `WindowGuardManager` for Background-Safe window cloaking, and relaunches unlocked apps.

```mermaid
sequenceDiagram
    participant A as Locked app
    participant S as Service (SYSTEM / Session 0)
    participant U as UI Companion (Your session)
    A->>S: process starts (Strict mode)
    S->>A: terminates process
    S->>U: Named Pipe: prompt for password
    U->>S: master password verified
    S->>S: caches timed unlock
    U->>A: relaunches app (EXE or shell:AppsFolder)
```

In **Background-Safe (Window)** mode, the service lets the process stay running while `WindowGuardManager` cloaks its windows in your session and requests password verification over the same Named Pipe.

<details>
<summary>Known behaviors &amp; best practices</summary>

- **Brief startup delay after login:** Because the `SYSTEM` service starts before Windows login while `SecureAppLocker.UI` launches with your user session, opening a locked app during the first few seconds after signing in may close it before the prompt finishes initializing. Wait a moment and try again.
- **Launch arguments & elevation:** Standard intercepted launches cannot preserve original command-line arguments or an initial "Run as administrator" click. Check **Run as Administrator** directly inside the prompt for elevation, or right-click the executable and choose **Run via SecureAppLocker** to launch with arguments and one-time parent immunity.
- **Bulk package managers (Winget, Scoop):** Bulk upgraders often hand setup tasks off to separate Windows services or COM hosts, breaking the parent-child process chain. If **System Tools Hardening** is enabled, use **Temporary Pause (Auto-Rearm)** (e.g., 15 or 30 minutes) before running bulk upgrades.
- **Native Windows toast notifications in Background-Safe mode:** Background-Safe hides an app's own custom popup windows, but native Windows toast banners (such as WhatsApp or Discord with OS alerts enabled) are rendered by Windows itself. Disable message previews in the app's settings or switch the app to **Strict** mode if you want toast text hidden too.

</details>

---

## Translations

SecureAppLocker uses single-file flat JSON translations with automatic English fallback—no coding tools or recompilation required.

- **New language:** Copy `Languages/en.template.json` to `Languages/<code>.json` using the [ISO 639-1 code](https://en.wikipedia.org/wiki/List_of_ISO_639_language_codes), translate the values under `strings`, and test live via **Language > Open Languages Folder** and **Reload**.
- **Updating an existing language:** Check [`Languages/STATUS.md`](Languages/STATUS.md) to see missing keys (ready to paste at the end of `strings`), updated English text, and removed keys. You do not need to sort keys manually—GitHub Actions aligns key order automatically after merge.

<details>
<summary>Checklist before opening a pull request</summary>

1. Update `meta` (keep `version` aligned with `en.template.json` once all changes are reviewed, and preserve original authors when editing an existing file).
2. Avoid raw, unreviewed machine translations, and keep button, badge, and tab labels concise so text does not overflow.
3. Test live across every tab in Manager, the app picker, and the password prompt.
4. *(Optional locally, automatic on PRs)* Run the validation script from the repo root (compatible with Windows PowerShell 5.1 and PowerShell 7):

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\Validate-Languages.ps1
```

</details>

The [Translation Guide](https://github.com/osmanonurkoc/SecureAppLocker/wiki/Translation-Guide) in the wiki covers every step, including Notepad editing, browser-only pull requests, and an Issue fallback.

---

## Development & Contributing

Bug reports, feature ideas, translations, and pull requests are welcome. For bugs, please include steps to reproduce and your Windows version, since process and window behavior varies across builds.

**Full transparency:** This project was built with **"vibe coding"** (roughly 50% AI assistance). Every line was reviewed and refactored by hand, then put through long-duration stress tests covering Session 0 / IPC deadlocks, window cloaking edge cases, memory stability, and fail-secure recovery.

<div align="center">

---

<sub>[MIT License](LICENSE) · Created by [@osmanonurkoc](https://osmanonurkoc.com)</sub>

</div>
