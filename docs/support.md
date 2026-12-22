# Mac Scanner and Fernwatch support

## If a local check needs attention

- **AI security** distinguishes unreadable items from routine supporting files. Choose **See why** to open the first unresolved item. Check its original location and settings before using the tool. A coverage warning alone does not establish an infection. Linked helpers, images and caches can be checked separately by selecting the original folder in **Scanner**.
- **Battery use** depends on active scans and enabled watches. An unchanged AI or startup watch normally compares metadata once per minute and rereads files after 30 minutes. A manual check or wake also rereads files. The last review time can stay unchanged while a watch is working. Use the menu bar shield to see enabled monitors. Quitting stops monitoring. Turning off a watch stops those checks and leaves other watches active.

- **Threat definitions** shows what was checked and when. Use **Refresh protection** to retry. Leave the app running for periodic updates. A ClamAV service cooldown can delay retries even if you click again. If a signed AI report is missing or stale, existing local warnings still matter. Retry before keeping any skill.
- **Check a download** uses a private copy. Use a direct public file link, without private tokens. Review the displayed source before saving. The copy expires after five minutes. If an item with the same name already exists, Mac Scanner leaves it alone. The separate Downloads watch starts after arrival.
- **Mac Scanner updates** shows the installed app version and last release check. “No public release yet” means no stable release was published for the app to compare. Local builds need a manual update even when all protection data is current. On an eligible signed build, turn off **Install on quit** to require confirmation for every release.

- **AI security** explains what a skill or integration can do. Check the source, restrict its permissions and remove unnecessary tools from your assistant’s settings. A warning alone does not establish malware. If a configuration is incomplete, inspect it manually before enabling it.
- **Startup & add-ons** shows requested extension permissions and launch definitions. Investigate unexpected changes in the original app or browser. Save a new comparison only after reviewing the items.
- **Scan before opening** checks a selected file and leaves it closed. New downloads are monitored only while the direct app is running and the setting is enabled. If a report is incomplete, resolve the access or definition problem and check again before use.
- **Menu bar shield** appears when you enable monitoring. Closing the window leaves checks running. Select the shield or click the Dock icon to reopen. Quit to stop. Enable **Open at login** under Scan settings if you want macOS to start the app at sign-in.
- **Keep scanner ready** can reduce waiting between scans. Turn it off under Scan settings to release idle memory. A first scan still needs to load the databases.
- **App updates** require the same publisher and Apple verification. If verification fails, keep the current installation. Local builds require a manual rebuild. Never disable Gatekeeper to work around an update error.


## Check a file

Keep the item closed. Choose it in the scanner, or choose its containing folder if you may want to quarantine a detection. A check can take longer on first use while the engine downloads databases. If an update fails, verify internet access and retry later. The malware scan stops when the three databases cannot be confirmed.

## Read the result

- **Detection** means ClamAV identified a match. Keep the file closed. Review its origin and the reported name before taking action.
- **Review** flags instructions or permissions worth inspecting. A warning can have a legitimate explanation.
- **Skipped** includes items the app could not fully inspect, such as encrypted archives, links and files over the size limit. Select a downloaded, accessible copy and try again.
- **No known matches** applies to the items inspected with those definitions. It does not guarantee that a file is safe.

For local link and manifest checks, choose **Links & extensions**. This reviews the address format or declared permissions. The checker does not open the site or run the extension.

## Quarantine and recovery

Confirm the specific item before moving it. In Fernwatch, choose **Quarantine → Restore** and select the original folder. Restoring a harmful file can put you at risk. Only restore trusted items. If the destination already exists, preserve it and resolve the conflict in Finder first. If verification fails, leave the file isolated. Do not remove the app or its storage until you have reviewed anything held in quarantine.

## Automatic checks and billing

Mac Scanner has optional Downloads monitoring and Daily Quick Scan under **Scanner → Automatic scans**. These direct-edition features do not require Fernwatch Pro.

Fernwatch is a development build. In **Folder watch**, choose a skills folder for **AI changes**, a folder for **New files**, or both. If a connection changes, **Show names** identifies changed entries after checking the file again. Confirm who supplied them before you enable them. Choose a smaller folder if a check is incomplete. Use Scanner to check for known malware. Close the window to keep watches running. In the menu bar, choose **Stop watching** to end both. You can also stop either watch separately in the window. Quit clears both selections.

Select **Restore purchases** to check Apple entitlements, or [manage subscriptions with Apple](https://apps.apple.com/account/subscriptions). Stopping monitoring or deleting an app does not cancel a subscription. [Apple handles purchase and refund requests](https://reportaproblem.apple.com/).

## Get help

Read the [privacy policy](privacy.md). For general issues, [open a public support request](https://github.com/Mreiffy/mac-scanner/issues/new) with your app version, macOS version, what you tried and the result. Leave out personal information, file paths, screenshots with identifying details, suspicious files, confidential links and scan reports. Do not post sensitive security reports publicly.
