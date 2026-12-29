# IDM Activation Script Rust Edition

A lightweight native Windows tool to activate and manage the trial of [Internet Download Manager](https://www.internetdownloadmanager.com/), rewritten in Rust.

<p align="center">
  <img src="./demo.png" alt="Screenshot">
</p>

## Usage

1. Install [IDM](https://www.internetdownloadmanager.com/download.html) (clean install, remove any previous cracks)
2. Run `ias-rs.exe` as Administrator
3. Pick one of the three modes:

| Mode | What it does |
|---|---|
| **Freeze Trial** | Pre-creates and locks IDM's trial-counter keys, so the 30-day trial never advances |
| **Activate** | Locks the keys and writes a registration block, so the serial check keeps passing |
| **Patch IDMan.exe** | Patches the binary itself: the license check always returns "licensed" and the registration dialog is skipped |

**Patch IDMan.exe** derives its targets from the file it is given, so it is not tied to one build:

| Step | Anchor |
|---|---|
| 1 | resource id of the `RT_DIALOG` template containing `Internet Download Manager Registration` (or the "Please enter your registration details" body), plus the id of the `RT_HTML` template carrying `daysLeftText` — the "You have N days left" purchase page shown when the trial is over |
| 2 | the constructor: the function that pushes that id (`push imm8` or `push imm32`) and calls the resource loader |
| 3 | every caller of that constructor whose next call is `CDialog::DoModal` |

There is also a filter for the **"IDM is corrupt — The main IDM executive file is damaged"** popup. Its text is not stored as plain text in the exe (it comes from a runtime string cache), so the filter does not rely on string anchors: the tool finds the `MessageBoxW` import thunk, wraps every `call MessageBoxW` site in `.text` with a relative call to a small stub appended in a new `.ias` section, and neutralises the HIGHLOW relocation entries for the replaced operands. The stub returns `IDOK` when the caption is exactly `IDM is corrupt`, or when the message text contains `fake Serial Number` (the periodic "has been registered with a fake Serial Number" nag shown when IDM re-validates the serial), and tail-jumps to the real `MessageBoxW` for every other message. It uses only relative addressing and a runtime-computed IAT pointer, so ASLR does not affect it; the `.ias` stub is rebuilt in place on later `/patch` runs, like `.ias2`.

The same corrupt-file check then opens `https://www.internetdownloadmanager.com/download2.html` in the browser. That URL is also a runtime string (it is not present in the exe), so the tool wraps every call site of the four delayed `SHELL32` URL-launch APIs (`ShellExecuteExW/A`, `ShellExecuteW/A`). Each stub scans both `lpFile` and `lpParameters` for `download2` (IDM's default-browser helper puts the browser exe in `lpFile` and the URL in `lpParameters`), and if either matches returns success (`TRUE` for `ShellExecuteEx*`, `42` for `ShellExecute*`) without calling the real API; otherwise it tail-jumps through the delay-import IAT slot. These stubs live in a second `.ias2` section, and existing wrapped sites are rebuilt in place when re-run, so later `/patch` runs keep them current.

Each of those `DoModal` calls is replaced with `xor eax,eax` + three `nop`s, so the dialog never runs and the callers take their existing "cancelled" path. Both dialog classes are patched, so the purchase page cannot appear either. The license check itself is left alone — the dialog is what blocks `/d` and what nags. The PE header checksum is recomputed afterwards, because IDM checks it and refuses to start (`IDMan.exe is damaged`) when it does not match.

The original is backed up once to `IDMan.exe.ias.bak` next to the exe; restore by renaming it back. IDM's own updater replaces the patched file — the hourly `/patch` guard (see below) re-applies the patch within the hour. Nothing else is touched: no registry keys, no serial.

If a future build changes both dialog strings and the tool reports *the registration dialog was not found*, the site list can be re-derived with a debugger (x64dbg, attach `IDMan.exe`, break on `DialogBoxIndirectParamW`, walk the return addresses back to the `call` that shows the registration dialog, then check its caller's `push <dialog id>`): add the resource title to `DIALOG_TITLES` and the tool finds the rest again.

```text
ias-rs.exe /patch    apply the binary patch headless
```

## Scheduled re-activation (headless, no UAC)

IDM 6.42b3+ periodically re-checks the serial and re-arms its nag through freshly generated registry keys, and IDM's self-updater can replace the patched `IDMan.exe` at any time. Register two Task Scheduler jobs:

```text
ias-rs.exe /task     register the jobs (runs "ias-rs.exe /act" every 30 days and "ias-rs.exe /patch" every hour)
ias-rs.exe /untask   remove them
```

`/act` re-locks the new IDM CLSID keys, re-applies the registration and re-applies the `IDMan.exe` patch without any UAC prompt; it appends its result lines to `%TEMP%\ias-rs.log`. An existing serial is kept and its 60-day re-check window is pushed forward, so the serial is not re-rolled on every run. Use the GUI **Activate** once (elevated) for the initial full activation.

`/patch` runs hourly (task `IAS-RS Patch Guard`) and restores the patch within the hour after an IDM self-update. When the file is already patched it returns without stopping a running IDM, so the guard is silent during normal use; when it does patch (`IDMan.exe` was replaced) it restarts IDM if it was open.

## How IDM re-checks the license

Nothing in this tool patches a binary. Everything below is registry state that `IDMan.exe` reads and writes on its own; the tool only decides whether those writes can land.

### State it keeps

| Value | Where | Meaning |
|---|---|---|
| `Model` | state keys | day-of-year of the last evaluation |
| `Therad` | state keys | trial day counter, `1`…`30` |
| `MData` | state keys | 256-byte token written when the serial fails; marks that key as consumed |
| `ptrk_scdt` | `HKCU\Software\DownloadManager` | next serial check, unix seconds — IDM sets it to now + 60 days |
| `LastCheckQU`, `LstCheck`, `radxcnt` | `HKCU\Software\DownloadManager` | last check time, last check date, check attempt counter |
| `tvfrdt` | `HKCU\Software\DownloadManager` | trial valid-until, unix seconds |
| `FName`, `LName`, `Email`, `Serial` | `HKCU\Software\DownloadManager` and `HKLM\...\Internet Download Manager` | registration block, re-read from the machine key before the exit path |

The counters live in five hard-coded CLSID keys that are present as literals in `IDMan.exe`, each with a `CURRENT_USER` and a `MACHINE` variant:

```text
{84797876-C678-1780-A556-0CD06786780F}
{07999AC3-058B-40BF-984F-69EB1E554CA7}
{79873CC5-3951-43ED-BDF9-D8759474B6FD}
{E6871B76-C3C8-44DD-B947-ABFFE144860D}
{5ED60779-4DE2-4E07-B862-974CA4FF2E9C}
```

They are stored under `HKCU\Software\Classes\Wow6432Node\CLSID` (x64) or `HKCU\Software\Classes\CLSID` (x86), mirrored in `HKU\<sid>` when the two hives are not synced.

### The cycle

```mermaid
flowchart TD
    A[IDM starts or a download begins] --> B{"ptrk_scdt due?"}
    B -- no --> L[Run normally, no nag]
    B -- yes --> C{Open a state key}
    C -- "ACCESS_DENIED (locked)" --> D[Assume a fresh trial<br/>Therad = 1]
    C -- opened --> E["delta = clamp(day-of-year − Model, 1, 20)<br/>Therad += delta; Model = today"]
    D --> L
    E --> F{Therad ≥ 30}
    F -- no --> L
    F -- yes --> G[Read Serial/FName/LName/Email<br/>from HKLM Internet Download Manager]
    G --> H{Serial 23 chars<br/>dashes at 5 / 11 / 17}
    H -- yes --> I[Write MData, run quietly]
    H -- no --> J["Write MData token, RegFlushKey, ExitProcess(0)<br/>= nag"]
```

Every launch bumps the attempt counter `radxcnt`, while the day arithmetic sits behind the `ptrk_scdt` window — that split is what makes a locked key freeze the trial instead of just corrupting a counter.

`Therad` advances at most 20 days per evaluation and stops at 30. `MData` is the anti-rollback marker: its presence makes IDM skip that key on the next pass, so deleting the serial alone no longer helps.

### What the tool does about it

```mermaid
flowchart TD
    subgraph idm [IDM]
        A[RegOpenKeyEx / RegSetValueEx<br/>on the 5 state keys]
        B[(trial counters<br/>Model, Therad, MData)]
        A -->|write| B
    end
    subgraph tool [ias-rs]
        C[lock_state_keys<br/>create + deny-ACE Everyone]
        D["seed_schedule<br/>ptrk_scdt = now + 60d"]
        F[Reset<br/>take ownership, drop ACE, delete]
    end
    C -->|blocks the open| A
    D -->|postpones the check| G[serial re-check]
    F -->|undoes| C
    E[task every 30 days] --> D
```

- **Freeze / Activate** pre-create all five keys (with their `CURRENT_USER` / `MACHINE` variants) and set a deny entry for `Everyone`, owner `S-1-0-0`. Every `RegSetValueExW` from IDM then fails, so `Model`/`Therad` never advance; the denied read also pushes IDM onto the `ACCESS_DENIED` branch, which starts the trial at day 1.
- **`/act`** keeps an existing registration block instead of re-rolling the serial, pushes `ptrk_scdt` to now + 60 days whenever it is less than 45 days away, and resets `radxcnt`. Once the launch counter passes 12, IDM re-validates the serial on every third start, so a random serial would be flagged again.
- **Reset** gives the key back to `Administrators` and `Everyone` (needs the elevated GUI process and `SeTakeOwnership`), then deletes it. IDM restarts itself over DCOM as soon as its CLSID keys are touched and holds them open, so the delete is retried after `taskkill` in a loop of 3; `{07999AC3-…}` usually comes back on its own with `Therad = 1`.
- Because the check still runs — `radxcnt` keeps incrementing and `LstCheck` is rewritten — the counter lock and the schedule window are what keep IDM quiet. A machine offline for more than 60 days with the task not running lets `ptrk_scdt` expire and the verification branch run.

### Verified on

`IDMan.exe` 6.43b20 (x86), Windows 10 22H2. The routine was located at `0x4e0a0`–`0x4e61c` of that build; the `MACHINE` / `CURRENT_USER` variants come from an obfuscated literal at `0x12f5c0` (XOR `0x12`, format `%s{%s}`). Addresses shift between IDM builds, the CLSID literals and value names have not so far.

## License

MIT
