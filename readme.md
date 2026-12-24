<div align="center">

<img width="860" src="assets/banner.png" alt="SecureAppLocker">

A system-level application locker for Windows that asks for a master password before a protected app opens.

[![Release](https://img.shields.io/github/v/release/osmanonurkoc/SecureAppLocker?style=flat&color=d99a00&labelColor=1b1b1b)](https://github.com/osmanonurkoc/SecureAppLocker/releases)
[![Downloads](https://img.shields.io/github/downloads/osmanonurkoc/SecureAppLocker/total?style=flat&color=d99a00&labelColor=1b1b1b)](https://github.com/osmanonurkoc/SecureAppLocker/releases)
[![Windows 10 and 11](https://img.shields.io/badge/Windows-10%20%7C%2011-d99a00?style=flat&labelColor=1b1b1b)](#setup)
[![.NET 10](https://img.shields.io/badge/.NET-10-d99a00?style=flat&labelColor=1b1b1b&logo=dotnet&logoColor=white)](#how-it-works)
[![WinUI 3](https://img.shields.io/badge/WinUI-3-d99a00?style=flat&labelColor=1b1b1b)](#screenshots)
[![MIT](https://img.shields.io/badge/license-MIT-d99a00?style=flat&labelColor=1b1b1b)](LICENSE)

<a href="https://github.com/osmanonurkoc/SecureAppLocker/releases/latest"><img height="58" src="assets/download.png" alt="Download the latest release"></a>

[What it protects against](#what-it-protects-against) | [Screenshots](#screenshots) | [Features](#features) | [Setup](#setup) | [How it works](#how-it-works) | [Translations](#translations)

<img width="446" src="screenshots/Password_Prompt.png" alt="The password prompt that appears when a locked browser is opened">

</div>

## What it protects against

| Who is at the PC | How well it holds |
|---|---|
| Standard Windows account | Cannot stop the service, which runs as `SYSTEM`, and cannot read or change the rules and password files, which are protected by ACLs |
| Local administrator | Can bypass it by stopping the service, changing the registry or taking ownership of the config folder |
| Local administrator, with System Tools Hardening on | The tools needed for that are behind the master password too. Booting into Safe Mode remains a way around it |

| Good for | Not made for |
|---|---|
| Parental controls, best with a standard Windows account for the child | Corporate endpoint security |
| Privacy from roommates, friends or family on a shared PC | Protecting highly sensitive or financial data from IT experts |
| Blocking distracting apps | Encrypting files or disks, it only locks the app itself |

## Screenshots

| Apps | Protection |
|:---:|:---:|
| <img src="screenshots/Tab_Apps.png" alt="List of locked apps with a switch for each"> | <img src="screenshots/Tab_Protection.png" alt="Master switch, timed pause, hardening and unlock settings"> |
| **USB keys** | **Trusted exceptions** |
| <img src="screenshots/Tab_USB_Keys.png" alt="Registered USB drives that unlock apps"> | <img src="screenshots/Trusted_Exceptions.png" alt="Editing a trusted rule with a wildcard"> |

All tabs are in [`screenshots`](screenshots/).

## Features

### Locking and unlocking

- Pick apps from the Start menu with search and multi-select, or browse for any `.exe`
- Unlock one app or all of them for a set time, for example 5, 15 or 60 minutes
- Pause protection for 5, 15, 30 or 60 minutes. The service keeps the timer, so locks come back even if Manager is closed
- Unlock automatically as soon as the typed password matches (optional)
- Run the unlocked app as administrator straight from the prompt
- Locking Windows (<kbd>Win</kbd> + <kbd>L</kbd>) ends every unlock at once

### USB key

Register one or more USB drives as keys. While one is plugged in there are no password prompts, and unplugging it locks everything again. Each drive gets a hidden 256-bit `.salkey` file that is bound to its Volume GUID and hardware ID.

### Against workarounds

| Attempt | What happens |
|---|---|
| Renaming the `.exe` | The original file name and product name are read from the file's metadata |
| Closing the password prompt by force | Lockdown Mode: protected apps are closed without a prompt until the prompt app is started again |
| Starting the app from another program | Blocked and logged, unless the parent is unlocked or trusted |
| Using admin tools | System Tools Hardening locks Command Prompt, PowerShell, Windows Terminal, Registry Editor, MMC, System Configuration and Task Manager |
| Uninstalling | The installer asks for the uninstall password you set during setup |

<details>
<summary>Trusted exceptions and audit log</summary>

When another program calls a locked app in the background (a browser extension calling `cmd.exe`, for example), the service blocks it silently and writes it to the **Audit Logs** tab. There you can choose **Trust Parent** or **Trust Command**, or ignore the entry.

Rules support `*` as a wildcard. `VSCodeUserSetup-*.tmp` covers every future installer such as `VSCodeUserSetup-x64-1.132.0.tmp`.

If a protected app is started by a process that is unlocked or trusted, there is no prompt, so wrapper scripts keep working.

</details>

<details>
<summary>Backup, recovery and languages</summary>

- Export and import protected apps, hardening state, exceptions and settings as JSON, with **Merge** or **Replace All**. Passwords, recovery keys and USB keys are never part of a backup.
- A recovery key, encrypted locally with DPAPI, resets the master password without internet.
- The language of Manager and the prompt can be switched live. Missing texts fall back to English.
- Manager checks GitHub Releases for updates.

</details>

## Setup

You need Windows 10 (1809 or later) or Windows 11, and administrator rights to install the service.

1. Download the installer from the [latest release](https://github.com/osmanonurkoc/SecureAppLocker/releases/latest)
2. Run it and set an uninstall password. Keep it safe, you need it to remove the program
3. Open **SecureAppLocker Manager** from the Start menu and sign in with the default password `1234`
4. Change the master password and save the recovery key
5. Add apps with **Select from Start Menu...** or **Browse & Add Executable...**

> [!IMPORTANT]
> Everyone who reads this page knows the default password. Change it before you rely on the locks.

## How it works

Windows keeps services and the desktop apart (Session 0 isolation), so the work is split between a service and a small app that shows the prompt.

```mermaid
sequenceDiagram
    participant A as Locked app
    participant S as Service (SYSTEM)
    participant P as Password prompt (your session)
    A->>S: process starts
    S->>A: closes it
    S->>P: named pipe: ask for the password
    P->>S: password is correct
    S->>S: allows the app for the set time
    P->>A: starts it again
```

How often the service checks for new processes can be set in the **Protection** tab, to balance CPU use against speed.

<details>
<summary>Known behavior</summary>

- **Right after login:** the service is already running before you log in, but the prompt app starts with your session. If you open a locked app in those first seconds it is closed without a prompt. Wait a moment and try again.
- **Launch arguments:** the prompt cannot pass on the original arguments or an initial "Run as administrator". Tick **Run as Administrator** in the prompt, or use **Run via SecureAppLocker** in the right-click menu, which also allows one trusted run.
- **Winget, Scoop and similar:** bulk upgrades often hand the setup over to other Windows services, so the parent check cannot follow them. With hardening on they are likely to be blocked. Use a temporary pause before running them.

</details>

## Translations

Copy `Languages/en.template.json` to `Languages/<code>.json` with the [ISO 639-1 code](https://en.wikipedia.org/wiki/List_of_ISO_639_language_codes), translate the values under `strings` and check them live with **Language > Open Languages Folder** and **Reload**. No coding tools are needed.

<details>
<summary>Checklist before a pull request</summary>

1. Update `meta`, keep `version` current and keep the original authors when you change an existing file
2. No unreviewed machine translations, and keep button and tab labels short so nothing overflows
3. Check every tab in Manager and the password prompt
4. Run the validation script, GitHub Actions runs it on translation pull requests too:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\Validate-Languages.ps1
```

</details>

The [Translation Guide](https://github.com/osmanonurkoc/SecureAppLocker/wiki/Translation-Guide) in the wiki explains every step, also for editing in the browser only.

## Contributing

Bug reports, ideas and pull requests are welcome. For bugs, please add steps to reproduce and your Windows version, because the process handling differs between setups.

This project was built with vibe coding, roughly 50% AI assistance. The code was reviewed and refactored by hand and went through long stress tests, including the service and session edge cases.

<div align="center"><sub>

[MIT License](LICENSE) | Created by [@osmanonurkoc](https://osmanonurkoc.com)

</sub></div>
