# Privacy policy

Updated December 22, 2026

Mac Scanner and Fernwatch inspect files locally. The apps do not send your selected files to us or to an online malware scanner. We do not serve ads, collect analytics or sell personal information. Neither app requires an account with us.

## What stays on your Mac

Mac Scanner stores your preferred view and watch choices on this Mac. If you enable notifications, macOS can show local warnings about a background check, including on the lock screen. These use fixed messages. They may identify the type of check, such as an AI review, but exclude file names, paths, web addresses, configuration values and detection details. Tapping a warning opens the relevant area of the app. Turn notifications off in **Home → Manage checks**, or change how macOS shows them in **System Settings → Notifications**.

The scanner reads files and metadata to look for known threats. Local link checks examine the text you paste without visiting the address. Extension checks read only the manifest you select. We do not keep a history of these two checks. A file you select from a cloud provider may be downloaded by macOS.

Fernwatch checks the files and folders you select. The two optional watches use folders you select and can continue in the menu bar after the window closes. AI changes keeps file paths, fingerprints and fixed warning categories in memory. The name of a changed AI connection is read again and shown locally only on request. Stopping AI watch or quitting clears this comparison. Both watches stop when you quit or lose subscription access. Up to 30 reports with file paths and findings stay in memory until you quit. Definitions and quarantined files, including original locations and file information needed for recovery, persist in the app’s private container.

Mac Scanner, the direct edition, also supports broader disk scans, scheduled checks and maintenance. If enabled, Downloads monitoring checks for changes while the app is running. Reports, file paths, action records, maintenance inventories, definitions and quarantine data remain in ~/Library/Application Support/Mac File Scanner until you remove them. History shows the 30 latest reports and older unresolved detections. Hiding an older report from the list does not erase it. The installation can also keep assistant integrations in locations you approve.

Review quarantine before removing either app. Restore only items you trust. Deleting the associated app data can permanently remove quarantined files. Local data may be included in backups you configure.

The direct app can optionally review startup property lists and installed extension manifests. While an AI or startup watch is enabled, the native app keeps paths and file metadata in memory to check for changes each minute. This temporary list stays out of the web view and saved history. The app discards it when you stop the watch or quit. Saving a comparison separately keeps the date and hashes of local paths, file contents and modes. The comparison stays on this Mac until replaced or removed with the application support data.

The installed AI review can read linked Markdown instructions from specific local skill sources, including the gstack checkout under your home folder. It verifies the destination one component at a time and reads only the manifest of a linked skill folder. For supporting links the app checks metadata only. A comparison fingerprint reflects changes to the source and its contents. Shared targets receive no quarantine or connection-name actions. The app never uploads these files, paths or fingerprints. See [installed AI report](../README.md#read-the-installed-ai-report) for the scope and limitations.

For installed skill checks, the direct app reads default global Skills CLI records at `~/.agents/.skill-lock.json` and `~/.local/state/skills/.skill-lock.json` if present. Project records are checked when selected. The current result may show up to four matching skill names using a restricted character set. These names and source values stay out of assistant responses and saved AI summaries. No shell history is read.

Reported campaign sources and fingerprints are bundled with the app and matched locally. For a supported skills.sh listing, Mac Scanner requests the named public repository tree from api.github.com and the chosen folder’s files from raw.githubusercontent.com. GitHub receives the corresponding public paths and ordinary network information. The checker does not request the directory page. It rejects known campaign sources before contacting them. It discards its private copy after a listing check.

While you opt into watching installed AI tools, Mac Scanner keeps the last 30 distinct summaries on this Mac. Each includes times, counts, coverage, rule version and warning categories. One combined fingerprint lets the app skip repeated results. This history omits file and connection names, paths, addresses, instructions and credentials. Turn off the watch to stop recording. In AI security, check this Mac, expand **Change history on this Mac** and choose **Clear history** to remove the summaries. A separate receipt stores when the AI rule feed was last checked successfully and a fingerprint of those rules.

## Automatic skill checks

The direct Mac app uses its existing Downloads monitor when both **New downloads** and **Watch AI tools** are on. It reads supported files in place on this Mac. The AI download warning list is held in memory until cleared or the app quits. The ordinary malware scan keeps its own reports. Notification text omits filenames.

Opening AI security reads the status of supported local assistant settings. Choosing **Set up…** and confirming adds a command to the assistant’s user settings, `~/.claude/settings.json` or `~/.codex/hooks.json`. The assistant controls trust. A connected assistant can start Mac Scanner’s local helper even when the window and app are closed. The assistant supplies a tool event that may contain sensitive text. The helper passes only the relevant tool type and proposed shell command or Claude Code web address to its checker through a local pipe. It does not run that command or read the conversation transcript.

For a supported literal skill request, Mac Scanner can contact GitHub for the public repository, folder or document, and contact its normal rule, report and malware update services. This can disclose owner, repository, ref and path information to GitHub. A repository name in a public-style install command can identify a private project. Avoid putting secrets in paths or commands. Use local file selection for private material. Mac Scanner does not send the whole tool event, credentials or command line to these services. It does not forward the assistant’s authentication headers.

The helper saves only the most recent result category and time per assistant in the local app data folder. It returns a short fixed explanation to the assistant when it pauses an action. The assistant may keep its own activity history. Choosing **Turn off…** removes the matching command and clears its local receipt. It does not delete a separately installed instruction skill or change the assistant’s own trust settings.

## Network connections

**Check a download** contacts the public URL you enter and any eligible redirect destinations. Avoid sensitive URLs, credentials and signed private links. A private temporary copy stays on this Mac during inspection. No download URL or content is added to scanner history. A file is placed in Downloads only after confirmation. A separate Downloads monitor, if enabled, can subsequently scan it and create a normal local report.

Direct Mac Scanner also checks for official definitions between scans while running, once you have started using them. It checks for AI instruction updates from GitHub and signed public AI reports from https://threat.cafe/ at launch and on a six-hour schedule. Requests disclose normal network information such as IP address. The app requests the shared report and signature without sending local names, addresses, file hashes, findings or contents. It stores a private signed snapshot and the time of its last successful check. Matching runs on this Mac. Filtered threat.cafe data is used under https://creativecommons.org/licenses/by/4.0/.

FreshClam contacts ClamAV’s update service for official threat definitions before scanning. This can send network information, software and database versions and a client identifier to the service. File contents and findings stay local.

Fernwatch uses Apple’s StoreKit for prices, purchases and subscription status. Apple processes payment and account details under its own privacy policy. The app checks entitlement information locally. We do not receive card details or operate a purchase server. You can manage or cancel subscriptions in the App Store.

Local AI reviews read selected inputs and supported assistant configuration files on this device. The optional monitor repeats installed-location checks while the app is running. Reports in memory contain file references and fixed review reasons. For package warnings, the direct app can display the registry, normalized package name and any exact version matched in the verified report feed. A name-only match omits any locally observed version. These display labels stay out of saved comparisons, AI change history and assistant output. Command arguments, config values and credentials are neither saved in reports nor sent to a service. The first installed-tools review keeps comparison fingerprints in memory. Saving a comparison stores hashes of paths, contents, access modes and connection entries, permission categories and the date in local app data. An explicit request to see a connection name shows the settings key in a native dialog. The web view does not receive that name. If you choose to quarantine a settings file, the private vault keeps the original file, including any credentials it contains, for recovery.

Mac Scanner contacts GitHub for manual or opt-in daily app release checks and AI rule updates. If you request a download or explicitly opt into verified app installations on quit, GitHub and its release asset service receive the release version, processor architecture and network request. Apple may be contacted for signature and notarization checks. If you request an online skill check, the source host and any permitted redirect destination receive the request for that public address. Use public links without private tokens. In the direct app, the latest 20 online checks can show source hosts, repository names, checked package file names and warning categories in memory until you quit. The app does not write those results to a cloud service. The assistant command omits source and package names from its output. Homebrew checks and upgrades contact Homebrew and its configured services. Choosing to open an external link opens the destination in your browser.

External providers can receive your IP address and ordinary technical request details. Their privacy policies apply to their services.

## Your choices

When a direct app monitor is enabled, closing the window leaves the app running in the menu bar. Quit to stop the monitors. Open at login is an independent, optional macOS setting. You can cancel a scan, turn off monitoring and change permissions in macOS System Settings. You can stop scheduled scans from Mac Scanner. We have no server copy of your scan history to retrieve or erase. Changes to these practices will be described here with an updated date.

For questions, use the public project support page at https://github.com/Mreiffy/mac-scanner/issues. Do not post personal files, full paths, private links or scan reports there.
