# Turning SniffX into a Windows .exe

Two supported routes exist for this project. The commands and option names
below were read out of the installed Flet 0.86.3 CLI
(`.venv/Lib/site-packages/flet_cli/`), and each claim points at the file and
line that decides it. A full build was not run in this working copy: it
downloads the Flutter SDK and roughly a gigabyte of toolchain, so the first
real run is yours to make — but every flag quoted here exists, and every key
name quoted here is the one the code actually reads.

## 1. Pick a route

| | `flet build windows` | `flet pack` |
|---|---|---|
| What you get | a folder with `SniffX.exe`, the Flutter runner, and an embedded CPython | a PyInstaller bundle (one file or one folder) wrapping Flet's prebuilt viewer |
| Python freezing | `serious_python` (Dart), which installs your `project.dependencies` into the bundle | PyInstaller, which must be installed separately |
| Icon | `assets\icon.ico` or `assets\icon.png` | `-i, --icon` (`.ico` on Windows) |
| Admin prompt | no option; edit the runner manifest | `--uac-admin` |
| Hidden imports / extra data | none needed — whole packages are installed | `--hidden-import`, `--add-data`, `--collect-all` |
| Bundle size | larger (full CPython + Flutter) | smaller, and `--onefile` is the default |
| Recommended | yes — this is what Flet targets for desktop | only if you need a single-file drop or a quick admin manifest |

Everything below assumes the first route unless a section says otherwise.

## 2. Install the toolchain

1. **Visual Studio 2022 Build Tools** with the *Desktop development with C++*
   workload (MSVC v143, Windows 11 SDK, CMake). Flet needs it because Flutter
   builds a native Windows runner; the Flet CLI never checks for it — it only
   runs `flutter doctor`, and only after a build has already failed
   (`flet_cli/commands/../flutter_base.py:463-495`).
2. **Flutter SDK 3.44.8**, exactly. That version is hard-coded in
   `flet/version.py:29` and validated in `flutter_base.py:158-190`. If `flutter`
   is not on `PATH`, the CLI offers to download that release into
   `%USERPROFILE%\flutter\3.44.8` (`utils/flutter.py:43-120`). Do not point the
   build at a newer Flutter you happen to have — pin it, or let Flet fetch its
   own.
3. **Network access on the first build**: the Python release to embed is chosen
   from a `manifest.json` published by `flet-dev/python-build` and cached under
   the Flet cache directory (`utils/python_versions.py:37-97`). For offline
   machines, set `FLET_PYTHON_BUILD_MANIFEST` to a local copy of that manifest.
4. This project's `requires-python = ">=3.14"` resolves to **CPython 3.14.6**
   bundled inside the app (`utils/python_versions.py:139-211`). If it ever
   errors with "`requires-python` does not match any supported Python version",
   the supported lines are 3.12, 3.13 and 3.14 — pass `--python-version 3.13`
   or widen the pin.

## 3. Configure the project

`pyproject.toml` already has the essentials. This is the block the repository
actually ships, so a first build needs no edits:

```toml
[project]
name = "sniffer"            # becomes the artifact name when [tool.flet] artifact is absent
version = "0.1.0"           # becomes the build version shown to users (build.py:161-167)
description = "..."         # goes into the app's metadata (build_base.py:1353-1357)
requires-python = ">=3.14"

[tool.flet]
product = "SniffX"          # display name; matches ui/brand.py APP_NAME
org = "sniffX"              # publisher, used in paths — see recordings_dir() in core/application.py
artifact = "SniffX"         # <- the exe file name: SniffX.exe
company = "KMT"
copyright = "2026 KMT"

[tool.flet.app]
module = "app"              # app.py in the project root
exclude = ["tools", "docs", ".flet"]
```

Two notes on what is deliberately *not* in it:

- **`build_number`.** The CLI forwards it to `flutter build` verbatim on every
  platform (`build.py:154-158`), and `--build-number` is an Android/iOS option
  with no documented Windows equivalent. Before setting it, confirm with
  `flutter build windows --help` — an option Flutter does not know fails the
  build rather than being ignored.
- **`captures` in `exclude`.** Recordings never land in the project tree;
  `recordings_dir()` resolves to `FLET_APP_STORAGE_DATA` in a packaged app and
  to `%LOCALAPPDATA%\sniffX\captures` from source, so there is nothing there to
  exclude. `company` and `copyright` are read at `build_base.py:1365,1368`; the
  PyInstaller route definitely uses them for the exe's version info
  (`__pyinstaller/win_utils.py:58-103`), and whether the Flutter runner
  surfaces them is only visible after a real build.

What those keys do, and the traps:

- **`module`** is read as `tool.flet.app.module`, and the CLI then requires
  `<module>.py` in the app root, failing with
  "`app.py` not found in the root of Flet app directory" otherwise
  (`build_base.py:859-872`). `app.py` is at the root here, so it is correct.
- **`exclude`** is `tool.flet.app.exclude` (`build_base.py:2315-2327`). It stops
  `tools/` — the test suite and the traffic-generator script — from being copied
  into the bundle. `"build"` is always excluded whether you list it or not.
- **`artifact`** decides the executable name
  (`build_base.py:901-908`): `--artifact` → `tool.flet.windows.artifact` →
  `tool.flet.artifact` → `--project-name` → `project.name`. Without the line
  above you ship `sniffer.exe` even though the product is called SniffX.
- **Keys the CLI does not read at all** — it will silently ignore them, so do
  not look for them here: `icon`, `script`, `name`, `add-data`, `hiddenimports`,
  `features`, `python_version`. There is no `[tool.flet.build]` section either.
- `tool.flet.windows.*` overrides exist for `artifact`, `org`, `bundle_id`,
  `dependencies`, `app.exclude`, `source_packages`, `cleanup.*`, `target_arch`
  if you want a Windows-only tweak.
- Optional shrink knobs, all honoured by the packer: `compile.app` (default
  true), `compile.packages` (default true), `cleanup.packages` (default true),
  `cleanup.app_files` (a comma-separated or list glob, `build_base.py:2362-2399`).

## 4. Icon

Put the icon in an `assets\` folder next to `app.py`, named `icon.ico` (or
`icon.png`). The CLI looks for `icon`, then a platform variant `icon_windows`,
and ranks formats `.png > .webp > .jpg > .gif > .bmp > .tif > .ico`; `.ico` is
accepted only on Windows and SVG is rejected with a warning
(`build_base.py:1765-1790`, `:2880-2920`). It feeds Flutter's
`flutter_launcher_icons` config, so one file covers the exe icon and the
taskbar identity.

This repository ships `assets\icon.png` (a 256 px square) already, so a build
needs no extra step. `assets\icon_dark.png` is the same logo drawn on
near-black for the dark theme's panels and `assets\icon.ico` the same logo in
the 16-256 px sizes Windows picks from; the packer ignores both because it only
looks for the `icon` name, and `ui/brand.py` is what chooses between them.
Running from source has no embedded icon, which is why `_configure_page` sets
`page.window.icon` to the absolute path of `icon.ico` — resolved from
`FLET_ASSETS_DIR` inside a packaged app, from the source tree otherwise. A PNG
path there is silently ignored and the runner's own logo stays.

A `.ico` with 16/32/48/256 px sizes looks right at every Windows scale. If you
only have a PNG, keep it square and at least 256 px.

## 5. Build

```powershell
uv sync                                    # runtime deps only; flet-cli is not a dependency
uv run flet build windows
```

`uv run flet` bootstraps `flet-cli` 0.86.3 on demand the first time (you will
see `Installing flet-cli 0.86.3 package...OK`); it needs the network and it is
not in `uv.lock`, so `uv sync` afterwards removes it again. For repeatable or
offline builds, add it to your `pyproject.toml` as a dev dependency instead of
relying on the bootstrap:

```toml
[dependency-groups]
dev = ["flet-cli==0.86.3"]
```

Useful flags for the first attempts:

- `-v` / `--verbose`, and `--no-rich-output` — the CLI itself suggests the latter
  as "preferable on Windows builds"; box-drawing output breaks under cp1252
  consoles.
- `--skip-flutter-doctor` to get the raw failure instead of a long doctor run.
- `uv run flet clean` (the `--clear-cache` flag still works but is deprecated) to
  throw away a stale build cache, and `-o dist\SniffX` to choose where the
  result is copied.
- `--build-version 1.2.0` instead of editing `pyproject.toml` for a one-off.
  Skip `--build-number` on this platform for the reason given in section 3:
  both flags are handed straight to `flutter build`, and only `--build-name`
  (which is what `--build-version` becomes) is known to the Windows builder.

### What lands where

- `build\flutter\` — the generated Flutter project. Regenerated; keep out of git.
- The Flutter runner builds to `build\flutter\build\windows\x64\runner\Release\*`
  (`build_base.py:94-102` and `resolve_output_path`, `:2688-2712`).
- `copy_build_output()` (`:2714-2769`) deletes `build\windows\` and copies the
  whole Release folder into it. **That is your deliverable**:
  `build\windows\SniffX.exe`, the Flutter runtime DLLs, and `data\` next to it —
  Flutter's assets plus the packaged Python payload that serious_python lays
  down. The exact sub-folder names come from the toolchain, so treat the
  directory as opaque and copy all of it.
- There is no `dist\` directory in this route — `dist\` belongs to `flet pack`.

Copy the **whole folder**, never the .exe alone: it is not self-contained.

## 6. Check the result

```powershell
build\windows\SniffX.exe
```

Run the checklist that only an exe can answer:

1. The start page lists interfaces. If the list is empty, Npcap is missing or the
   process is not elevated — see the next section; it is not a packaging bug.
2. Start a capture, watch packets paint, click one, open *Follow TCP stream*.
3. Open a `.pcapng` file and export CSV and PCAP — `exporters\` and the Scapy
   layers it dissects lazily are the parts a bundler is most likely to miss.
4. Toggle dark mode, quit, relaunch: the saved theme must survive, which proves
   the app is writing to a per-user location rather than its own folder.
5. `security\detectors` still fire — run `uv run python tools/icmp_flood_test.py`
   against the same machine, then compare with the exe's alerts.

## 7. Npcap and administrator rights

Live capture on Windows needs Npcap installed and, unless it was installed with
*"WinPAPI API compatibility"* plus the device-user option, an elevated process.
Neither is bundled, and `flet build` has no option to request elevation — it is
a Flutter runner setting, not a Flet one. Choose deliberately:

- **Ask the user to run as administrator.** Simple, honest, matches the README.
- **Ship an elevation-friendly installer** and let the shortcut carry *Run as
  administrator*.
- **Install the manifest into the runner yourself.** After one build, edit the
  generated project under `build\flutter\windows\runner\` so the exe embeds
  `requestedExecutionLevel level="requireAdministrator"`, then rebuild. Do this
  only if you can also test that the app still starts from Explorer normally;
  a required-elevation exe cannot be launched by a non-admin double-click without
  a UAC prompt, which is the point — but a *wrong* manifest means it will not
  launch at all.
- **`flet pack --uac-admin`** does exactly this through PyInstaller
  (`flet_cli/commands/pack.py:134`, `:265-269`), if that route appeals.

Tell users to install Npcap from <https://npcap.com/>; the app's start page
already explains that a missing adapter or missing Npcap means no interfaces.

## 8. Distribute

- **Zip the folder** for a portable copy. Nothing installs, nothing registers;
  antivirus heuristics on PyInstaller-style bundles are milder for this layout.
- **Inno Setup** for a real installer. A minimal script:

  ```inno
  [Setup]
  AppName=SniffX
  AppVersion=0.1.0
  AppPublisher=KMT
  DefaultDirName={autopf}\SniffX
  OutputBaseFilename=SniffX-setup
  ArchitecturesInstallIn64BitMode=x64compatible

  [Files]
  Source: "build\windows\*"; DestDir: "{app}"; Flags: recursesubdirs

  [Icons]
  Name: "{autoprograms}\SniffX"; Filename: "{app}\SniffX.exe"

  [Run]
  Filename: "{app}\SniffX.exe"; Description: "Launch SniffX"; Flags: nowait postinstall skipifsilent

  [Code]
  // Npcap is a separate, machine-wide install; say so once at the end.
  procedure CurPageChanged(CurPageID: Integer);
  begin
    if CurPageID = wpFinished then
      MsgBox('Live capture needs Npcap (https://npcap.com) and an elevated ' +
             'process. Exporting and reading capture files works without it.',
             mbInformation, MB_OK);
  end;
  ```

  Do not try to download and run the Npcap installer from the setup — it needs
  its own elevation and its license asks an explicit question.

- **Signing**: the Flet CLI does nothing about Windows code signing — the only
  signing options it has are macOS (`--codesign-identity`) and Android
  (`--android-signing-*`). Unsigned exes will trigger SmartScreen "Windows
  protected your PC"; either sign with an EV/OV certificate and `signtool`, or
  accept the prompt and document it for your users.
- **Versioned names** (`SniffX-0.1.0-setup.exe`) make roll-back possible without
  touching the app.

## 9. When it fails

| Symptom | Cause and fix |
|---|---|
| `app.py not found in the root of Flet app directory` | `module` is wrong, or you ran the build from a parent directory. Pass the app path: `uv run flet build windows .` |
| A key you added under `[tool.flet]` appears to do nothing | It is not one of the keys listed in section 3. The CLI reads a fixed set and ignores the rest. |
| `Unhandled exception: Unsupported Python version` / `requires-python ... does not match` | The bundled CPython lines are 3.12/3.13/3.14. Pin `--python-version`, or fix `requires-python`. |
| Could not obtain the Python build manifest | No network to GitHub. Set `FLET_PYTHON_BUILD_MANIFEST` to a local `manifest.json`. |
| Flutter/C++ compile errors, then a long `flutter doctor` run | Missing *Desktop development with C++* workload. Install it; rerun with `--skip-flutter-doctor` for the raw error. |
| Wrong Flutter version complaint | Something else put a `flutter` on `PATH`. Use the SDK Flet downloads, or `flutter version 3.44.8`. |
| Build succeeds but a protocol detail is missing at runtime | The dependency in the bundle differs from your `.venv`: `flet build` installs `project.dependencies` itself (`build_base.py:2222-2272`), so pin `scapy` and `flet` versions in that list, not only in `uv.lock`. |
| Exe flashes and closes | Run it from a terminal to see the message. It must stay inside its copied folder. |
| Old build artifacts reused | `uv run flet clean`, and delete `build\` (`.gitignore` already excludes it). |

## 10. Optional: the `flet pack` route

`flet pack` still exists in 0.86.3 (`commands/pack.py`) and is a different
thing: PyInstaller around Flet's prebuilt viewer, with none of the `[tool.flet]`
configuration read at all.

```powershell
uv add --dev pyinstaller
uv run flet pack app.py --name SniffX `
  --product-name SniffX --company-name KMT --copyright "2026 KMT" `
  --icon assets\icon.ico --uac-admin `
  --hidden-import scapy.layers.inet6 --hidden-import scapy.layers.dns `
  --add-data "assets;assets"
```

- Default is `--onefile`; add `-D` for a folder, which starts faster and is
  easier to inspect (`pack.py:44-51`, `:266-272`).
- Output goes to `dist\` (`--distpath`, `pack.py:52-57`).
- No console window unless `--debug-console <anything>` is passed — it is a
  valued option, and any value counts as true (`pack.py:128-132`, `:241-243`).
- `--add-data` values are forwarded to PyInstaller unchanged (`pack.py:249-252`),
  so use Windows' `source;destination` separator even though Flet's own help
  text writes it with a colon.
- Scapy imports its protocol layers lazily, so a frozen build can miss them:
  test DNS/TLS/HTTP detail views, and add what fails as `--hidden-import`, or
  `--pyinstaller-build-args=--collect-all=scapy` (`pack.py:58-82`, `:142`) if
  several are missing.

## 11. Continuous builds

A Windows runner already has the MSVC toolchain that Visual Studio images ship;
check whether your runner image provides Flutter 3.44.8, and let the Flet CLI
download it into `%USERPROFILE%\flutter\3.44.8` if it does not. The first build
still pays the downloads either way. Keep the caches for
`~\AppData\Local\Pub\Cache`, `~\.cache\flet`, and `build\flutter`; run
`uv sync --frozen` so the lockfile decides versions; upload `build\windows\` as
an artifact before zipping it in a separate step, so a failed zip still leaves
you the runnable folder.
