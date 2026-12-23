# Mac Scanner

**[Get Mac Scanner for your Mac](docs/download.md)** · [Official releases](https://github.com/Mreiffy/mac-scanner/releases) · [Help](docs/support.md)

For a point-and-click installation, use the disk image for your Mac listed in a stable release. If there are no releases or only source files, please wait for the signed installer. You don’t need a developer tool or a command to install a published version.

A local malware scanner and maintenance app for macOS, with a native window, a botanical interface, and reviewable file actions. Choose a Quick scan, a Full scan, or individual files and folders. Before every scan, the app asks FreshClam to update ClamAV’s official threat definitions. It starts inspecting files only after FreshClam confirms the daily, main, and bytecode databases.

![Mac Scanner Home with setup, scan choices and the status of each check](docs/review-23/simple-960.png)

## Start with Simple mode

1. Open **Home → Set up checks**. If some checks are on, choose **Review setup**. Review the choices, including notifications and a first quick scan, then choose **Turn on checks**. You can also scan manually or choose each setting in **Manage checks**.
2. Allow the requested access in macOS for the checks you want. Return to Home. An amber message explains a problem and links to the next step. A pending login item or denied Downloads permission still needs your attention.
3. Leave Mac Scanner running. You can close the window when the shield is in the menu bar. Quitting stops the watches. A separately enabled daily scan runs at 9 AM while signed in.

New files directly in Downloads are checked after arrival. **Wait for the result before opening a file.** Routine checks can miss threats. If you see a warning, leave the item closed and open the relevant report. Mac Scanner asks before moving or removing anything.

Use **Advanced** for the full sidebar and shortcuts to database versions, scanner memory, scheduling and app updates. Reports show additional engine details where available. Changing views preserves checks, file selections, running tasks and confirmations. **More tools** and **Scanner** keep the same actions accessible in Simple mode. [Compare both views](docs/review-23/)

This repository contains two editions. **Mac Scanner** is the direct Mac app described below. **Fernwatch** is a separate sandboxed Mac App Store development build with a working name and simulated StoreKit products. It has not been submitted to Apple. See the [Store build and launch checklist](docs/app-store.md), [privacy policy](docs/privacy.md) and [support guide](docs/support.md).

See [release qualification](docs/release-qualification.md) for reproducible checks, scan timings, limitations and the gates before paid distribution. [Compare builds 21 and 22](docs/review-22/) for scan results, AI warnings and cleanup. [Build 21](docs/review-21/) covers background power use and installed AI reviews. [Build 20](docs/review-20/) added checked downloads, signed AI reports and visible update status. [Build 19](docs/review-19/) covers AI permissions, skill packages and monitoring.

Both apps include **Links & extensions**. Paste a web address to review its destination and common warning signs without visiting it. Choose an unpacked browser extension’s `manifest.json` to review sensitive permissions and broad site access. These checks do not determine the reputation of a website or certify an extension. In Mac Scanner, open **Local Checks & Privacy** from the app menu to check an address against the bundled skill-source list or to review data practices offline. The address stays in that window. Use **AI security** for a complete package check.

## Install on your Mac

The standalone app for macOS 14.8 or later includes ClamAV 1.5.5 and Python 3.13.18. Once a notarized disk image is published, open the image for your Mac’s architecture and drag **Mac Scanner** into Applications. Use **Scanner → Mac Scanner updates** or **Mac Scanner → Check for Mac Scanner Updates…** to check GitHub for a newer stable release. The app shows the installed version and the last outcome. Daily checks are optional and off by default. They retry failed network checks after an hour while running. A successful request with no published release is shown separately. A locally signed app requires a manual rebuild. Its threat definitions update independently.

A signed release normally asks before downloading and before restarting. The installer checks the architecture, size, GitHub SHA-256 digest, newer version and build, same Developer ID team and Apple notarization. It verifies the read-only disk image, app and staged copy, waits for active operations and preserves the previous copy for rollback through launch. Only writable installations named Mac Scanner.app are supported.

**Install on quit** is a separate opt-in for a notarized copy in a writable Applications folder with daily checks enabled. Confirming it authorizes verified upgrades from that same publisher after quitting. Turning off daily checks also clears that consent. The helper rechecks the latest stable release, publisher and permission, defers if the app reopens or a scanner resource is busy, and checks the installed copy again. It leaves the app closed, restores the old copy on verification failure and moves the previous build to Trash on success. Your scan data stays in your Library. [Public releases](https://github.com/Mreiffy/mac-scanner/releases)

### Build from source

For the lightweight Homebrew edition, you’ll need macOS 13 or later, Apple’s Command Line Tools, and Homebrew with a supported ClamAV formula. Both Apple silicon and Intel builds use the toolchain installed on that Mac. See [Homebrew’s installation guide](https://brew.sh/).

If the Command Line Tools are missing, run `xcode-select --install` and finish Apple’s installer. Then run these commands in Terminal.

```sh
git clone https://github.com/Mreiffy/mac-scanner.git
cd mac-scanner
./Install.command
```

The installer installs ClamAV through Homebrew if needed, compiles the native app, signs it locally, and opens it from **~/Applications/Mac Scanner.app**. To build a copy without installing or opening it, run `./build-mac.sh`. To update, run `git pull --ff-only` and rerun the installer. It stages and verifies the new build, waits for active scans, and replaces the installed app in place. Once the new app launches, it moves the old build to Trash. Desktop aliases and scan data stay in place. An existing standalone installation keeps its bundled runtime. To install an already tested build directly, run `./Install.command "/path/to/Mac Scanner.app"`.

## Run a scan

- **Quick scan** is recommended for routine checks. It starts with common user and system launch-agent and launch-daemon folders, then checks the entire Downloads tree. Large archives and disk images can take time.
- **Recent scan** checks the same startup locations and limits Downloads to files with a creation, modification or metadata change timestamp in the last 24 hours. The report shows the cutoff and how many older files were outside this scan. This is a narrower check. Timestamps can be misleading, especially for moved folders. Use Quick scan to include older files. Scheduled scans continue to use Quick scan.
- **Full scan** checks accessible regular files across the startup System and Data volumes, including applications and user folders. It skips virtual filesystems, network and external mounts, and the scanner’s own data. macOS controls access to protected folders. A large startup disk can take hours.
- **Files & folders** lets you open the native picker with **Choose files or folders…**. Hold Command to select multiple files, folders, or both. Review the selected paths, then choose **Scan selection**. You can include an external drive or select your home folder here.

In Finder, select files or folders and use **Services → Scan with Mac Scanner**, drop them onto the app icon, or drag them into the window. Review the selected paths, then choose **Scan selection**. The Finder service can be enabled in System Settings under Keyboard → Keyboard Shortcuts → Services.

### Protection updates

Expand **Threat definitions** to see the versions of all three ClamAV databases and the latest AI rule check. **Refresh protection** refreshes protection data without scanning personal files. The first download can exceed 100 MB. It starts with a scan or a manual check. After that Mac Scanner checks every six hours while running, including after wake when due. Connection failures schedule another attempt in 15 minutes. FreshClam cooldowns take precedence. A concurrent definition check takes priority, and the background worker tries again a minute later. A background refresh never replaces a scan's own check.

### Check a download

In **Scanner → Check a download**, paste a direct public HTTPS file link. The direct app checks a private copy with fresh ClamAV definitions and signed AI reports. Text and ZIP downloads also go through instruction checks. Supported documents, media and Mac installers have a 128 MiB limit. Text and ZIP files have a 4 MiB limit, with the same conservative member checks as skill reviews. Web pages, unsupported filenames and transfers without a verifiable end are rejected.

If the checks finish without a match, review the final host, name and size. Select **Save to Downloads** and confirm within five minutes, or discard the copy. The app rechecks the exact bytes, marks the copy for macOS quarantine, refuses overwrites and never opens it. Positive, cancelled, expired or incomplete checks do not offer a file to keep. A clean result cannot guarantee safety. Separate browser downloads still arrive before the optional watch can check them.

### Automatic scans

**Background power use** ([#32](https://github.com/Mreiffy/mac-scanner/issues/32)) depends on which watches you enable. AI and startup watches check file and folder metadata about once a minute. While nothing changes, the app keeps the last review visible without starting another review worker. The displayed time is the last content review. A change, uncertainty about the metadata, a wake from sleep or a manual request triggers a full review. The app also rereads the contents after 30 minutes to catch missed changes. A busy or sleeping Mac can delay a check. Turning off these watches removes their recurring work. Definition checks and app update checks have separate deadlines.

The idle comparison never authorizes file actions or skips a requested virus scan. Hidden windows pause visual updates. Downloads still get their own event, settling and retry checks.

**Scan before opening** checks one file without opening it. This check can run during a full scan. It shares the preflight queue with AI checks, refreshes definitions and saves an actionable report. Concurrent scans can load a second engine. A later change requires a new check.

Monitoring is optional. Enable new downloads in **Scanner → Scan settings**, or choose **Watch for changes** in **AI security** or **Startup & add-ons**. While a monitor is on, closing the window leaves the app running. Select the menu bar shield for status, pending checks and review shortcuts. Reopen from the shield or the Dock. **Quit Mac Scanner** stops monitoring. When no monitor is on, closing the window quits as before.

**Open at login** asks macOS to start Mac Scanner when you sign in. It never enables checks for you. macOS may require approval in System Settings → Login Items. Checks cannot run while the Mac sleeps. On wake the app rechecks monitored locations against its existing snapshots. Use a Quick scan to cover files from periods when the app was quit.

- **New downloads** checks new or changed files directly inside Downloads while the app is running. It starts with a snapshot of existing files. A native directory event schedules a metadata check. Two stable observations at least 1.5 seconds apart are required. A 20-second reconciliation pass catches missed events and in-place changes. It ignores directories, hidden files, links, cloud placeholders and common temporary download names. Turning it off clears queued automatic checks. An already running check can still finish.
  - During a manual scan, the app checks settled downloads in groups of up to eight files. If more files are waiting, the next group can start as soon as the previous one finishes, even while the manual scan is paused. The app finishes in-flight inspections, checks definitions again, verifies the loaded engine and records a separate download report before resuming the manual work. If the engine changed, another check owns the update lock or the current scan ends first, waiting downloads get the next scan slot. A waiting manual scan can run between download batches. **New downloads** shows queued and active counts and the last fully checked batch in this session. Check Scan history for the verdict.
  - If the definition check fails or the worker stops unexpectedly, the monitor retries after about 1, 5 and 15 minutes, or later if FreshClam requests a cooldown. New arrivals join the waiting batch. **New downloads** shows the next check or the number still unchecked after all three retries. Run a quick scan after resolving the error. Each missed file is cleared from the watch only when a completed, saved scan checks it without a coverage issue. A changed or removed file is handled by the next folder check.
  - Retries run only while monitoring stays on and Mac Scanner stays running. Turning monitoring back on starts a fresh snapshot. Use Quick scan to cover the gap. A download can open before it is checked.
- **Daily Quick Scan** checks the usual locations at 9 AM local time while signed in. macOS can request approval in Login Items. A sleeping Mac can run the job after waking. A busy scanner delays the daily check until it is free. Repeated triggers share one pending check and a completed daily scan suppresses duplicate triggers that day. Definitions are checked after the wait. The result appears in Scan history.

These checks do not block access while a file is downloading. A stalled download can look complete, and a file can arrive and disappear between observations. For an immediate decision, keep the item closed and scan it directly. Review **Activity** or **Scan history** for incomplete checks, including failed definition updates.

### Performance and verification

Mac Scanner uses one local ClamAV engine for a disk scan. Workers keep separate numbered ClamAV connections, one outstanding descriptor each. A lost connection is retried once on a new one. If the engine still can’t finish a file, that file is listed as not checked and the scan continues. A mismatched reply, or an engine that stops, fails the scan. Directory names stream from verified descriptors and completed work is collected through a bounded set of outstanding tasks. Reports distinguish queue and setup time from file inspection. The live test alternates connection modes on the same warmed engine and reports five inspection trials on 520 harmless inputs per mode. It adjusts concurrency at the start of inspection and about every 30 seconds. On a Mac with enough cores, RAM and temporary storage it can inspect up to eight files at once on external power or six on battery. Large downloads share this same limit. Low Power Mode or a battery at 20% or less limits new work to two concurrent inspections. Memory pressure reduces the limit to one. Higher concurrency may use more battery.

Every scan checks official definitions. The app can reuse the loaded engine for 30 seconds if the engine and databases are unchanged. Turn on **Keep scanner ready** under Scan settings to increase that to five minutes for subsequent window scans when memory pressure is normal. This can use over 1 GB of RAM. Quitting, turning the switch off or memory pressure releases the engine after the current scan. Scheduled and Terminal scans release it when they finish.

**Quick scan** and **Recent scan** can reverify a file against a previous complete, clean result within the same running app session, including while the window is hidden for monitoring. This also applies to files that finished before you cancelled an inspection. The app checks identity and timestamps and reads the full data fork to recompute SHA-256. It checks resource forks separately on every pass. After the engine has been released on idle, a repeat check with unchanged verified databases can use that index without reloading ClamAV. A new file, changed content, a resource fork that needs inspection or a failed fingerprint requires the engine. The scanner rechecks database identity under the update lock before loading it. A database change during revalidation stops the scan and requires a retry. The index holds up to 20,000 entries in memory only. Engine or database changes invalidate the index. Full scans, custom selections, automatic download checks, scheduled scans and AI checks always go through ClamAV.

Live progress shows elapsed time, files and bytes checked per second, and the total size of files currently in progress. A rough time remaining appears when file counts and bytes agree with a comparable previous scan. File mix can change the estimate substantially. Reports show active inspection time, reuse counts and up to three filenames for inspections that took a second or longer. The shield appears during a scan. The sweep starts when file inspection begins. Each light on the inner ring represents one file in progress at the last update, up to eight. The lights, speed and time estimate disappear after ten seconds without a file update. Its motion indicates activity, never a percentage complete. Waiting, pausing and cancelling stop the animation. The full status remains visible with Reduce Motion on. **Pause scan** lets in-flight inspections finish, then waits for **Resume scan**. Pausing keeps the engine in memory and other disk scans in the queue. You can cancel at any stage.

The first update can download over 100 MB. If FreshClam cannot confirm the updates, including during a CDN cooldown or while offline, the app stops before scanning. Choose **Retry automatically** on a timed cooldown and keep the result open. You can cancel the retry or leave the result. **Retry this scan** repeats a saved scope and its original selection. Standalone app updates include the engine. The Homebrew edition uses `brew upgrade clamav`.

Open **Threat definitions** on the home screen to see the last successful update check, the newest installed daily database version, and its publication time from ClamAV’s database header. This view reads local information. It also identifies missing databases and the latest update failure, including the earliest retry time when FreshClam supplies one.

If you leave a scan running in the background, open Activity in the upper-right corner to find each new report. **Scan history** shows the last 30 saved scans plus older reports with unresolved detections. Reopening the app rebuilds this list from local reports. If a report cannot be read, the app warns that history is incomplete. **Needs review** counts reports with unresolved detections, including restored files and reports with missing action records. **Incomplete** includes skipped items, scans with no files checked, cancellations and failures. A scan can appear in both filters. **Scan again** repeats a saved scan, including the original paths for a custom selection.

The report starts with the outcome and what to do next. A clear result applies only to the files checked. Skipped items, empty selections and interrupted scans have separate explanations. **Scan details** includes the selected locations, timing and definition information when available. If an update fails, the report states whether any files were checked and shows recovery advice. Expand **Scan details** for the original update error.

The headline identifies both unresolved files and unchecked items. A report can show **3 unchecked · 1 quarantined** even when no detections are left to review. The totals below it describe the original scan. Use **Review flagged file** or **Review first flagged file** to reach the first unresolved match, even on a later page. In long reports **First file to review** is also available by the list. Each file shows its path and status. Expand **Detection details** for the signature name. **Show in Finder** selects the file without opening it. Every removal action requires separate confirmation. If the action history is unreadable, check Quarantine and rescan the original location before taking action.

Expand a category under **What couldn’t be checked** to see why items were skipped. **Select for rescan** puts a saved path in Files & folders for review. Starting the new scan checks definitions again.

## Handle a detection

- New actions record a finding’s disposition separately from its scan results. Reopen **Scan history** to see whether the file was quarantined, restored, deleted from quarantine, or sent to Trash. **Open Quarantine** leads back to the vault. **Select for rescan** prepares a restored file for inspection. Reports from earlier versions may predate action tracking.
- The **Review skipped items** shortcut includes the count. It opens restricted folders first when present, with a link to macOS privacy settings. You can leave access unchanged. Other groups explain how to handle cloud content, encrypted files and inspection limits.
- **Quarantine** moves an individual detected file into a private vault on the same volume and disables its permissions. The app records the original path, identity, permissions, and a SHA-256 checksum. If the file changed after the scan, the app asks for a rescan.
- You may leave a file in **Quarantine** while you verify it. The vault shows the original name, path and isolation reason. It lets you restore an item to its original folder or permanently delete the isolated copy. Restore verifies the recorded checksums and requires the original destination to be unoccupied. New receipts cover both data and resource forks. If a prior restore was interrupted after moving the file, **Finish restore** verifies that same file before restoring permissions.
- **Move to Trash** uses the macOS Trash. **Review app removal** handles a detection inside an eligible app bundle as a whole. Quit the app first. Apple system apps are protected.
- For older reports that lack file identity information, run a fresh scan before removal. An older quarantine entry without a content checksum can be restored and rescanned before permanent deletion. Cross-volume quarantine and multiply linked files require separate review.

File actions on separate targets can run concurrently. Mac Scanner coordinates changes to the same file, a parent folder, a hard link or a retained duplicate. It removes idle per-item locks after an action finishes.

## Startup & add-ons

Review the plists in your own and shared LaunchAgents folders and shared LaunchDaemons, your zsh and bash profiles, plus installed extension manifests for Chrome, Chromium, Edge and Brave in Default and numbered profiles. Optional and requested permissions can differ from active grants. Safari, Firefox, login items managed by other mechanisms and the code behind each entry are outside this review. Use **Links & extensions** to check an individual unpacked manifest.

**High concern** marks a launch item that borrows an Apple or Google name but starts something else, loads extra code into another app, or runs a command that downloads, decodes or conceals code. Shell profiles are checked for the same commands. A profile that is a link, as dotfile managers create, is listed but not read. Profiles change often, so edits to them are not part of a saved comparison.

**Save comparison** asks for confirmation, checks the list again and stores only local hashes of paths, file contents and modes with the date. A saved comparison never suppresses permission warnings. Incomplete checks disable saving and removal counts. The optional watch repeats every minute while running. The app can draw attention to new signals. Review changes in the original app or browser before removing anything.

## AI security

**Check this Mac** reviews supported Claude Code, Claude Desktop, Codex, shared agent, Cursor, VS Code, Windsurf, Gemini CLI, GitHub Copilot, ChatGPT skills and MCP locations listed in [security_review.py](security_review.py). **Choose files or folders** covers project-specific instructions and manifests, including AGENTS.md, CLAUDE.md and SKILL.md. The optional switch checks the installed locations once per minute while the app is running. It does not monitor selected folders or conversations.

Local reviews use bundled text rules, any newer cached rules and local policy checks. Updates cannot remove built-in warnings. Open the activity menu to return to a running check or an unresolved signal. The checks flag automatic hooks, permissive approvals, local commands, remote MCP connections, credential forwarding and broad file scopes. Review a flagged tool’s publisher and permissions before enabling it. Values and commands stay out of the report. Each pass is bounded to 3,000 entries, ten levels, 2 MiB per file and 32 MiB total. TOML parsing uses Python 3.11+ in the standalone app. Only `tsconfig.json` accepts comments and trailing commas. These static checks cannot establish runtime behavior. Use a file scan for malware signatures.

### Read the installed AI report

- **High concern** marks patterns that rarely belong in instructions for an assistant, such as a hidden comment aimed at it, a reverse shell or a fake password prompt. These come first. Each text warning gives the line number so you can read the original. The app never shows the text itself. [What the checks look for and where they fall short](docs/detection.md)
- **To review** includes risk signals such as code, changed permissions and reported package matches. A reported version can appear in documentation. Check what you have installed before using the tool.
- **Incomplete** shows checks that could not finish. Choose **Review details** or **See why** for the affected file and next step. If the same gap remains while watching, use **See why** near the top of the screen. After correcting settings in the host app, choose **Recheck installed tools** to repeat the installed review. **Protection sources** lists routine rule and package feed details. Outdated or unavailable package reports still appear in the result. Reported matches and changed connections keep their priority.
- **Linked** shows Markdown read from verified local paths under a supported skills folder or `~/.gstack/repos/gstack`. For a shared skill folder, only its direct `SKILL.md` is read through this check. Other eligible links must point to the same document name. Links outside this scope, chained links, unsafe permissions, missing targets and unsupported settings links remain incomplete. Manual selections still skip links.
- **Supporting** lists items outside the text check. Examples include PNG assets, empty setup markers, recognized binary caches and verified helper links. Only metadata is checked for linked helpers. Code warnings can also appear under **To review**. Use **Scanner** on the original file or folder for a malware check. An exclusion never counts as a checked file or enables saving a partial comparison.

### Change history on this Mac

With **Watch for changes** enabled, the app keeps summaries of up to 30 distinct checks in its local data directory. Run **Check this Mac** to see them after relaunch. Each entry shows the check time, warning categories, coverage and changes against the comparison in effect then. A second connection triggers a new entry even when the warning category stays the same. Identical repeat checks do not fill the list. **Clear history** removes the summaries after confirmation and leaves the comparison and current warnings intact. The next monitored check starts a new list. A date for the rule feed means the app successfully checked that exact ruleset. The check time does not measure when a rule was written.

### Compare installed tools

The first installed-tools check creates an in-memory comparison for the current app session. **Save comparison** asks for confirmation, reads the files again, and saves only local fingerprints, the date and permission categories. A later check highlights added or edited instructions, new or changed MCP connections, changes to permission signals and removal counts. Reordering entries can change a file without creating a new connection. Names identify configuration entries, not verified publishers. A renamed connection can appear as a removal and an addition. A saved comparison never silences a permission warning. Incomplete reviews cannot replace the saved comparison or establish full removal counts. The review covers up to 1,024 enabled connection entries per pass.

Expand a result and choose **Show connection name** to see the connection key in a native dialog after a fresh identity check. Secrets, URLs, arguments and connection keys stay out of the web view. Disable an unfamiliar connection in the host app. **Quarantine instructions** moves only the installed skill’s SKILL.md. **Quarantine settings** is available for a dedicated, single-connection MCP file without other settings in a supported location. Both actions require confirmation. Shared configurations always need manual review. Restart the host to reload its settings. Existing processes can keep running. Restore trusted files from **Quarantine**. A selection check is read-only and independent of the installed-tools comparison.

### Automatic AI skill checks

In the direct Mac app, choose the protection you want. The settings are independent.

- **After a file arrives**, turn on **Home → Manage checks → New downloads** and **Watch AI tools**. While Mac Scanner runs, the existing Downloads monitor also sends supported new or changed Markdown, skill packages and install records to a local AI review. Check Home or the menu bar shield for warnings. Keep the file closed until both the ordinary virus scan and the AI check finish.
- **Before your assistant acts**, open **AI security → Automatic skill checks → Set up…** for Claude Code or Codex. Confirm the change, restart the assistant and review Mac Scanner under `/hooks`. A saved setting alone does not establish trust. Ask the assistant to run `echo mac-scanner-check` in its shell. It should stop the command. Choose **Refresh** in Mac Scanner and look for **Test received** with a new time.

Once trusted, the assistant invokes the local check on supported requests, even when Mac Scanner is closed. A proposed installation stays paused even when a copy passes. The original request could fetch different bytes. Review the publisher and use only the exact checked copy. Use **Turn off…** for each assistant before moving or uninstalling Mac Scanner.

This does not intercept every shell command, browser download or cloud session. See the [supported actions and limits](docs/review-25/), [troubleshooting steps](docs/support.md#automatic-skill-checks) and [privacy details](docs/privacy.md#automatic-skill-checks).

### Check a skills.sh listing

Choose **AI security → Check a skill link**. Paste the public link without secrets. For a supported `https://skills.sh/owner/repository/skill-name` address, Mac Scanner checks the complete skill folder directly on GitHub. It checks the source before connecting, verifies the file list and includes the helpers. It never opens the leaderboard or runs the instructions. A copied name, an audit badge or a top ranking can’t verify a publisher.

- **Source blocked** means the source matches a reported address. Stop. Choose **Check installed skills** if you may have used it.
- **Confirm the publisher** means the directory alone cannot establish who wrote the skill. Find the original link on the publisher’s own site. Compare both parts of the GitHub repository name and check that folder separately. A listing check never saves or authorizes installation, even with `--keep`.
- **Check incomplete** means the checker could not verify the whole package. Use the original GitHub folder or complete ZIP. Don’t run a setup command to find out what it installs.

Already tried a skill? Choose **Check this Mac** and open **Review details**. The direct app checks supported AI folders and the two default global Skills CLI records. For project-specific `skills-lock.json`, other locations or a downloaded package, use **Choose files or folders…**. An install record can remain after removal. A warning about a reference alone doesn’t show that a script ran. See [next steps](docs/support.md#check-a-skill-from-a-directory).

The [incident data](docs/review-24/#evidence-and-limits) ships with the app. Changing this snapshot requires an app update. The separate rule and signed report feeds continue to refresh. The integration depends on assistants calling the checker. It cannot block installations in other tools, intercept a browser or stop a terminal command. For a bulk install or an update, check every candidate and use only the exact bytes that passed.

### AI skill and Markdown checks

**Checked files** lists each package member with its own warnings. Review the highlighted helpers before trusting the manifest. The app shows the requested public host, the requested GitHub repository when available, other hosts contacted for the download, and a Git tree identifier when supplied. A host or repository name cannot establish the publisher’s identity. The app treats package names as plain text. Links referenced in a document need separate checks. The assistant command omits package member names and source metadata so an untrusted label cannot become a new instruction.

Open **AI security** to inspect a public HTTPS Markdown URL, GitHub skill folder, GitHub file link, or ZIP. For installation, use **Check the entire skill package** with the full ZIP or GitHub folder. Pasting a GitHub folder link or a GitHub link to `SKILL.md`, including a raw file link, selects package mode automatically. In this mode a manifest link checks its containing folder. Choose **Cancel check** to stop an individual check. Checking a standalone document covers only that document. Mac Scanner downloads the candidate into a private temporary folder, refreshes ClamAV, and checks the bytes locally. A skill check can finish while a full disk scan is running. The two workers share the official definitions and coordinate updates before loading their engines. Additional skill checks wait their turn. Mac Scanner inspects ZIP members without extracting or executing them. Supported packages have at most 256 entries, 4 MiB per file or download, and 16 MiB of expanded content. For a GitHub folder the checker takes the file list from one Git tree, verifies every downloaded Git blob against it and constructs a ZIP containing only those files. It accepts up to 64 files totalling 4 MiB. Incomplete trees, changed files and linked content stop the check.

The Mac app checks the project's [versioned AI rules](definitions/skill-rules.json) at launch and every six hours while running. A preflight that grants use requires a fresh HTTPS check of these rules and ClamAV's official definitions. A reported source can be refused offline. The AI rules are maintained in this repository. They flag known instruction patterns, credential access, execution hooks, and other content that needs review. They can miss novel or obfuscated instructions and can flag benign documentation. The checks use public HTTPS sources without account credentials. Private networks, failed updates, and incomplete inspections stop the preflight.

**Signed AI package reports** come from [threat.cafe](https://threat.cafe/developers/) under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Mac Scanner filters the [shared feed](https://threat.cafe/feed.json) to known-bad reports. It compares exact file hashes, explicit npm and PyPI version pins, and requested GitHub repositories locally. A direct app result can show up to four distinct matching package references from the signed feed. If there are more, the result says so. A document can mention a package without installing it. Avoid installing a flagged version and confirm a suitable release with the publisher. The assistant command continues to return categories without package identifiers.

Some reports identify a package but leave the version unspecified (`*`). Mac Scanner gives a separate name-only warning for explicit references, npm dependency declarations and the first package in supported `npx` and `npm` commands. Verify the publisher and the actual release. Matching a name or repository does not establish that a particular version is harmful or that it ran. Mac Scanner never executes the command or resolves package ranges. Reports do not cover every release, transitive dependency, skill or attack. No negative record overrides a warning.

The direct app pins the [publisher’s Ed25519 public key](https://threat.cafe/pubkey.pem) for `tc-ed25519-2026-02` in `VerifyIndicators.swift`. CryptoKit verifies the original bytes on download and on every cache read. New keys require a reviewed build. The app rechecks the detached signature within six hours while running, downloads a new payload only on change and rejects expired updates, version downgrades and conflicting versions. A failed refresh preserves the previous verified snapshot. Offline local checks can still warn from older data. A skill preflight cannot keep a copy without a current verified snapshot. Use the packaged app’s CLI so the native verifier is present.

**Assistant instructions** installs the [Agent Skill](skills/mac-scanner-preflight/SKILL.md) for Claude Code or Codex on the Mac. The app identifies a matching installation and leaves customized copies alone. Start a new session after installing. For another skill-capable assistant, import the same skill and give it access to the local checker. A hosted ChatGPT session needs an authorized tool that can run it on this Mac. These instructions rely on the host choosing to call the checker. Installing them does not enable automatic checks.

The CLI returns JSON. For example, with the default per-user installation:

```sh
preflight="$HOME/Applications/Mac Scanner.app/Contents/Resources/mac-scanner-preflight"
"$preflight" -- 'https://example.org/guide.md'
"$preflight" --skill --keep -- 'https://example.org/skill.zip'
```

Exit 0 with `no_known_matches` permits the next step. `--keep` returns a private file containing the exact checked bytes and their SHA-256. Use that file for an approved import and delete it afterward. Exit 1 reports `blocked` or `review_required`, and exit 2 reports `incomplete`. Reviewed content, archive filenames, and remote error text are kept out of the agent's verdict. The scanner discards its staging copy by default.

## Mac care

Choose tools from the sidebar or use the navigation menu in a compact window. **Review my Mac** inventories cleanup and storage candidates, samples performance and then runs a quick malware scan. It checks Homebrew app updates in parallel. Homebrew update checks can run alongside malware scans and file reviews. Open the activity menu in the upper-right corner to return to a running task. You can navigate, inspect performance, or authorize independent file actions while a scan runs. Confirmations remain native. Actions sharing a file, a containing folder, or a package-management resource coordinate before applying changes, and recheck their targets. Choose **Choose another scan** during a scan to queue another selection. The activity menu shows queued scans and lets you remove them. The activity panel shows the current review step and elapsed time. During a malware scan, it shows definition checks, engine preparation, file counts, and the latest item reported by the worker. Each removal or upgrade remains a separate decision.

| Tool | What you can do |
| --- | --- |
| Cleanup | Review regular files in your user caches and logs that are over 30 days old. Select individual items or review a batch of exact paths before moving them to Trash. Selected files and their total size stay visible when you return to the same review. Refreshing the review clears the selection. |
| Storage | Find what uses your space, including hidden developer and AI folders. See what tools rebuild, what needs a closer look and what to clear in another app. Recent AI tasks, project copies, Docker data and AI models are never preselected, and project copies, Docker data and models cannot be removed here. You confirm the exact paths, and folders move to the Trash. Space returns after you empty it. Home shows available space, including what macOS frees by itself, and tells you when it is low. Review files at least 100 MiB, files at least 1 MiB last modified over 180 days ago, SHA-256 duplicates, and visually similar pictures. A duplicate removal rechecks both files. Files with a macOS resource fork require individual review and are excluded from duplicate cleanup. Similar-photo matches open in Finder for comparison. |
| Cloud storage | Find large files under iCloud Drive and local cloud-provider folders. For a fully uploaded, conflict-free iCloud file, remove its local download while keeping its cloud copy. Other providers use their own Finder controls. |
| Apps | Move eligible app bundles from Applications or your user Applications folder to Trash. Review exact bundle-ID matches for caches, logs, preferences, saved state, and application support separately after uninstall. This data can include user content. |
| Updates | Check and upgrade eligible Homebrew casks individually. Open Apple’s own App Store and Software Update screens for their updates. |
| Performance | Inspect disk capacity, process CPU and memory use, request a normal quit from a running user app, and open Activity Monitor or Login Items. |
| Quarantine | Review detections, restore verified content without overwriting another file, or confirm permanent deletion inside the vault. |

The personal-file review covers Downloads, Desktop, Documents, Movies, Music, and Pictures. It skips symlinks, application packages, Photos libraries, and dataless placeholders during content comparisons. Duplicate comparison covers regular files from 4 KiB to 512 MiB and limits hashing to 5,000 candidate files or 8 GiB. Similar-photo review uses local Image I/O thumbnails for up to 800 images of at most 25 MiB each. Each group shows up to 120 results. Reported sizes are logical file sizes. APFS clones, compression, and Trash retention can affect actual space recovered.

To uninstall the scanner, choose **Mac care → Uninstall Mac Scanner**. This moves the app to Trash and quits it. Quarantined files, reports, definitions, and Homebrew stay on your Mac. Review quarantine before manually removing its data directory.

## Coverage and privacy

ClamAV inspects regular files, their nonempty macOS resource forks, and supported archive and document formats. Detections represent signature or heuristic matches. Encrypted content flagged by ClamAV, reported unpacking limits, unreadable items, and oversized files appear under skipped items. The scanner excludes symlinks, special files, and its own working directories. It limits individual files to 1 GiB and aggregate scan size to 1,536 MiB per input, including archive expansion. File-format support and internal engine limits also affect coverage.

This scanner supports manual scans, scheduled checks and optional monitoring of Downloads. System-wide interception, process-memory inspection, and automatic remediation are outside its scope. macOS privacy permissions determine which folders it can read. A result with zero detections describes the files ClamAV inspected during that scan.

File data stays on the Mac. The scan worker passes read-only file descriptors to a temporary ClamAV process through a private Unix socket. The app contacts ClamAV’s update service for definitions. The Mac Scanner update menu checks GitHub. Homebrew cask update checks contact Homebrew and its configured repositories. Photo comparisons run locally. The daily Quick Scan uses a per-user macOS launch agent when enabled. The app stores definitions, the private quarantine, care reviews, and per-scan JSON reports under `~/Library/Application Support/Mac File Scanner/`. History shows the latest 30 reports and older reports that still need action. New reports keep every detection, full category counts and up to 25 example paths per coverage category. The report shows 25 detections per page. Use the range menu to jump to any page. Earlier reports may lack details beyond the first 250 detections. Repeat the scan to inspect those locations again. Each skipped item contributes once, under its primary reason. An inaccessible folder counts as one folder because its contents could not be listed. Older reports keep their original list of skipped items.

## Terminal use

The command-line entry point uses the same update and detection pipeline.

```sh
/usr/bin/python3 scanner.py quick
/usr/bin/python3 scanner.py recent
/usr/bin/python3 scanner.py health
/usr/bin/python3 scanner.py full
/usr/bin/python3 scanner.py home
/usr/bin/python3 scanner.py custom -- "$HOME/Downloads/example.zip"
/usr/bin/python3 scanner.py --json custom -- "$HOME/Downloads"
```

Exit status 0 means the scan finished with no detections or reported skipped items. Status 1 means a completed scan found detections. Status 2 means a partial, failed, or cancelled scan, or a result that could not be saved to history. Findings remain visible if the history write fails. A partial scan can also contain detections. Cloud files and folders marked as dataless appear under skipped items. Intentional symlink exclusions have a separate counter.

## Verify

```sh
python3 -m unittest discover -s tests -v
./build-mac.sh
```

The Mac build also exercises the native WebKit bridge, Trash, and care worker on GitHub Actions. The **Standalone detection and recovery** workflow runs on version tags and on request. It downloads fresh official definitions, checks harmless EICAR detections in file data, an archive, and a resource fork, then tests quarantine, restoration and deletion. On Intel and Apple silicon the workflow also measures inspection time for an initial and a repeat Quick Scan of 67 benign fixtures, samples peak memory, and verifies that replacing a previously clean file with EICAR produces a detection. The fixture benchmark uses a temporary home and startup directory with warm definitions. [Run summaries](https://github.com/Mreiffy/mac-scanner/actions/workflows/live-scan.yml)

### Build a standalone release

On each target architecture, `packaging/standalone.sh --local` builds an ad-hoc-signed app for local testing. The build verifies the download hashes for the upstream Python runtime and ClamAV package. The app uses its bundled workers and ClamAV certificate directory. Homebrew is optional for Mac care’s cask management.

For distribution, follow the [owner’s release checklist](docs/direct-release.md). Build and notarize on both architectures. Verify the pair, review the generated download links and include the corresponding upstream source archives and licenses. The checks never create tags or publish a release.

For a harmless end-to-end detection check, use the standard [EICAR antivirus test file](https://www.eicar.org/download-anti-malware-testfile/), select it in a custom scan, and confirm that the result names the test signature. The [ClamAV documentation](https://docs.clamav.net/) describes the detection engine and its limits.

The refresh icon uses Bootstrap Icons under the [MIT license](licenses/bootstrap-icons.txt).
