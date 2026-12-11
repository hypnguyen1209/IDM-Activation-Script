# IDM Activation Script Rust Edition

A lightweight native Windows tool to activate and manage the trial of [Internet Download Manager](https://www.internetdownloadmanager.com/), rewritten in Rust.

<p align="center">
  <img src="./demo.png" alt="Screenshot">
</p>

## Usage

1. Install [IDM](https://www.internetdownloadmanager.com/download.html) (clean install, remove any previous cracks)
2. Run `ias-rs.exe` as Administrator
3. Click **Freeze Trial** (recommended) or **Activate**

## Scheduled re-activation (headless, no UAC)

IDM 6.42b3+ periodically re-checks the serial and re-arms its nag through freshly generated registry keys. Register a Task Scheduler job that repeats every 30 days (runs at 12:00, also fires if the PC was off at that time):

```text
ias-rs.exe /task     register the job (runs "ias-rs.exe /act" headless)
ias-rs.exe /untask   remove it
```

`/act` re-locks the new IDM CLSID keys and re-applies the registration without any UAC prompt; it logs one line to `%TEMP%\ias-rs.log`. An existing serial is kept and its 60-day re-check window is pushed forward, so the serial is not re-rolled on every run. Use the GUI **Activate** once (elevated) for the initial full activation.

## License

MIT
