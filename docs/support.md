# Mac Scanner and Fernwatch support

## Getting started with Mac Scanner

Choose **Set up checks** on Home, review both checkboxes and choose **Turn on checks**. If you already use some checks, choose **Review setup**. To enable just one, choose **Manage checks**. Turning on daily app checks leaves the existing installation choice alone. Each scan checks for current threat definitions separately.

| What you see | What to do |
| --- | --- |
| Allow Downloads access | Open **Files & Folders** and allow Downloads Folder for Mac Scanner. Return to Home and run a quick scan to cover files that arrived while access was off. |
| Allow login items | Open **Login Items** and allow the requested Mac Scanner items. Starting the app when you sign in and running the morning scan are separate controls. |
| Check login settings | Make sure the app is installed in Applications. Review Login Items, return to **Manage checks** and try the switch again. |
| Allow notifications | Choose **Open Notifications**, select Mac Scanner and allow banners or alerts. Focus or lock screen settings can delay or hide messages. You can also leave notifications off and check Home yourself. |
| Review flagged files | Keep them closed. Open the report and use **Quarantine** if you want to isolate a file while you investigate. A confirmation is required. |
| An update didn’t finish | Choose **Review updates**. Follow the advice beside **Refresh protection**. If you see a retry time, wait until then. After a successful update, scan the file again. |
| AI updates delayed | Leave Mac Scanner running. It retries automatically. Wait to install new AI tools. Run the skill check again after the update. Virus scans check their own definitions separately. |
| Check missed downloads | Check your connection and the threat updates first. Keep missed files closed and run **Quick scan** to check Downloads again. |

To stop background monitoring and scheduled scans, turn off the watches, **Open at login**, **Daily Quick Scan** and notifications in **Manage checks**. For daily app checks, use **Scanner → Mac Scanner updates**. You can still scan files manually. Switching between Simple and Advanced changes the view only.

## Automatic skill checks

**For downloads**, turn on **New downloads** and **Watch AI tools** under **Home → Manage checks**. Allow access to Downloads. You can close the window and keep working. Quitting stops both watches. **Open at login** helps them resume when you sign in. If Home shows **Check a new download**, choose **See downloads**. Keep that file closed. **Show in Finder** locates it. **Clear this list** only clears the current AI download results.

**For Claude Code and local Codex**, set up each assistant once.

1. In **AI security → Automatic skill checks**, choose **Set up…** next to the assistant. Confirm the change in the Mac dialog. **Instructions only** means the assistant has optional guidance and still needs this separate setup.
2. Restart the assistant. Open `/hooks`. Review the Mac Scanner entry and approve it if prompted. Leave security prompts and other checks enabled.
3. Ask the assistant to run `echo mac-scanner-check` in its shell. A working connection deliberately stops this harmless command. In Mac Scanner, choose **Refresh** and look for **Test received** with a new time. This confirms that request only.
4. After setup, checks run on supported requests without a pasted link. If the assistant pauses, keep the skill closed and verify the source. A clean copy cannot authorize a new download. For an incomplete check, refresh protection, then try one public skill folder at a time.

If the test prints normally, the assistant didn't send a usable check. Verify the local profile, version and hook permissions. Managed, custom or remote sessions may not support this. If settings are unavailable, do not replace the file or relax its permissions. Use **Check a skill link** or **Choose files or folders…** and ask your administrator about managed settings.

**To stop** these checks, choose **Turn off…** for each assistant and restart it. Do this before moving or uninstalling the app. If the app was already moved, return it to its original Applications folder and disconnect it there. Closing Mac Scanner does not disable assistant checks. [See supported requests and screenshots](review-25/).

## Check a skill from a directory

1. Open **AI security → Check a skill link**. Paste a public skills.sh link. Don’t paste a command, private link or access token.
2. If you see **Source blocked**, don’t install it. Choose **Check installed skills** if you might have tried it. If the app asks you to **Confirm the publisher**, find the skill on its creator’s own site. Match both the GitHub owner and repository and use **Enter publisher link** to check that folder. Popularity and a familiar name can be copied.
3. If you see a warning about setup scripts, hidden code, a missing file or an incomplete check, leave the skill off. Ask the publisher for the original complete package. A previous check only covers the version that was inspected.

**Already installed a skill?** Choose **AI security → Check this Mac → Review details**. For a project, use **Choose files or folders…** to include its skills folder and `skills-lock.json`. A record may remain after removal and cannot prove a skill ran. Keep the record. Stop any tasks using a reported skill, remove the affected skill in the AI app, then restart that app and check again. A shared skill may need to be removed at its original location. Quarantining one document leaves its helpers in place.

[Vercel’s guidance](https://vercel.com/kb/bulletin/security-bulletin-malicious-agent-skills-listed-on-skills-sh) says the analyzed Windows payload exits on macOS. Remove affected skills on your Mac. If the same skill was installed on Windows or Linux with access to a mounted Windows drive, follow the linked incident guidance for that machine. Use a clean device for account recovery. Future copies can behave differently.

**Watch for changes** checks supported installed locations while Mac Scanner runs. Before installation, use an assistant connection you have tested or the link checker. Other programs can still download or run code. Never open a suspicious file to test it.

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
