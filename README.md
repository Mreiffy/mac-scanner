# Mac File Scanner

A local, on-demand malware scanner for macOS. Choose a quick scan, your home folder, or files and folders in Finder. Before every scan, the app asks FreshClam to update ClamAV’s official threat definitions. It starts inspecting files only after FreshClam confirms the daily, main, and bytecode databases.

## Install on your Mac

You’ll need macOS 13 or later, Apple’s Command Line Tools, and Homebrew with a supported ClamAV formula. Both Apple silicon and Intel builds use the toolchain installed on that Mac. See [Homebrew’s installation guide](https://brew.sh/).

If the Command Line Tools are missing, run `xcode-select --install` and finish Apple’s installer. Then run these commands in Terminal.

```sh
git clone https://github.com/Mreiffy/mac-scanner.git
cd mac-scanner
./Install.command
```

The installer installs ClamAV through Homebrew if needed, compiles the native app, signs it locally, and opens it from **~/Applications/Mac File Scanner.app**. To build a copy without installing or opening it, run `./build-mac.sh`. To install a newer version, quit the app, move the old app bundle aside, run `git pull --ff-only` in the checkout, and rerun the installer. The scan history stays in your Library.

## Run a scan

- **Quick scan** checks Downloads and common user and system launch-agent and launch-daemon folders.
- **Home folder** checks the accessible regular files under your home directory.
- **Custom** opens a native picker for one or more files and folders, including mounted volumes.

Choose **Start scan**. The app shows definition updates, engine startup, and file inspection as separate stages. The first update can download over 100 MB. If FreshClam cannot confirm the updates, including during a CDN cooldown or while offline, the app stops before scanning. Retry after the reported cooldown expires. Engine upgrades come separately through `brew upgrade clamav`.

Results include signature names, file paths, and skipped items. **Show in Finder** selects a detected file without opening it. Leave a flagged file closed while you investigate the signature and decide how to handle it. Scans never automatically move or delete your files.

## Coverage and privacy

ClamAV inspects the contents of supported archives and document formats. Detections represent signature or heuristic matches. Encrypted content flagged by ClamAV, reported unpacking limits, unreadable items, and oversized files appear under skipped items. The scanner excludes symlinks, special files, and its own working directories. It limits individual files to 400 MiB and archive expansion to 1000 MiB per input. File-format support and internal engine limits also affect coverage.

This is an on-demand file scanner. Real-time interception, process-memory inspection, and automatic remediation are outside its scope. macOS privacy permissions determine which folders it can read. A result with zero detections describes the files ClamAV inspected during that scan.

File data stays on the Mac. The scan worker passes read-only file descriptors to a temporary ClamAV process through a private Unix socket. The app contacts ClamAV’s update service for definitions. No browser server or background system service is installed. The app stores definitions and per-scan JSON reports under `~/Library/Application Support/Mac File Scanner/`. History shows the latest 30 reports. Each report keeps counts for the whole run and the first 250 details per category.

## Terminal use

The command-line entry point uses the same update and detection pipeline.

```sh
/usr/bin/python3 scanner.py quick
/usr/bin/python3 scanner.py home
/usr/bin/python3 scanner.py custom -- "$HOME/Downloads/example.zip"
/usr/bin/python3 scanner.py --json custom -- "$HOME/Downloads"
```

Exit status 0 means the scan finished with no detections or reported skipped items. Status 1 means a completed scan found detections. Status 2 means a partial, failed, or cancelled scan. A partial scan can also contain detections. Intentional symlink exclusions have a separate counter.

## Verify

```sh
python3 -m unittest discover -s tests -v
./build-mac.sh
```

For a harmless end-to-end detection check, use the standard [EICAR antivirus test file](https://www.eicar.org/download-anti-malware-testfile/), select it in a custom scan, and confirm that the result names the test signature. The [ClamAV documentation](https://docs.clamav.net/) describes the detection engine and its limits.

The refresh icon uses Bootstrap Icons under the [MIT license](licenses/bootstrap-icons.txt).
