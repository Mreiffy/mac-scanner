# Mac Scanner and Fernwatch support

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

Fernwatch is a development build. Folder watch checks one selected folder while the app is open. To stop it, choose **Folder watch → Stop watching** or quit. Select **Restore purchases** to check Apple entitlements, or [manage subscriptions with Apple](https://apps.apple.com/account/subscriptions). Stopping monitoring or deleting an app does not cancel a subscription. [Apple handles purchase and refund requests](https://reportaproblem.apple.com/).

## Get help

Read the [privacy policy](privacy.md). For general issues, [open a public support request](https://github.com/Mreiffy/mac-scanner/issues/new) with your app version, macOS version, what you tried and the result. Leave out personal information, file paths, screenshots with identifying details, suspicious files, confidential links and scan reports. Do not post sensitive security reports publicly.
