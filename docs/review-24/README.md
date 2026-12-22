# Checking a skill before you trust it

[Issue #48](https://github.com/Mreiffy/mac-scanner/issues/48) · [Owner review #47](https://github.com/Mreiffy/mac-scanner/pull/47) · [What to do if you used a skill](../support.md#check-a-skill-from-a-directory)

Mac Scanner 1.17.0 (24) checks for copied skills in the direct Mac app. These are native Mac WebKit captures with fictional names and sample results. They compare [1.16.0 (23)](https://github.com/Mreiffy/mac-scanner/commit/8fabafb622eb756d1954247d341b4975c37ca057) with the [build 24 interface](https://github.com/Mreiffy/mac-scanner/commit/d2a667bd7db0bd7e94db89376b12ceb55a76dfe1). Native title bars, the footer and macOS prompts are outside the captures. The separate App Store development edition is unchanged.

## Before and after

| Task and window | Previous | Updated |
| --- | --- | --- |
| Find the link checker, 960 pt | ![Previously, find the link checker](before-start-960.png) | ![Now, find the link checker](after-start-960.png) |
| Find the link checker, 610 pt | ![Previously, find the link checker](before-start-610.png) | ![Now, find the link checker](after-start-610.png) |
| Paste a directory link, 960 pt | ![Previously, paste a directory link](before-form-960.png) | ![Now, paste a directory link](after-form-960.png) |
| Paste a directory link, 610 pt | ![Previously, paste a directory link](before-form-610.png) | ![Now, paste a directory link](after-form-610.png) |
| Review a reported install record, 960 pt | ![Previously, review a reported install record](before-installed-960.png) | ![Now, review a reported install record](after-installed-960.png) |
| Review a reported install record, 610 pt | ![Previously, review a reported install record](before-installed-610.png) | ![Now, review a reported install record](after-installed-610.png) |

## Decisions and next steps

| What to do | 960 × 616 | 610 × 402 |
| --- | --- | --- |
| Stop at a reported source. Use **Check installed skills** to check this Mac. | ![Source blocked, standard](after-blocked-960.png) | ![Source blocked, compact](after-blocked-610.png) |
| Match the owner and repository with the publisher’s site. Check the original folder separately. | ![Confirm the publisher, standard](after-publisher-960.png) | ![Confirm the publisher, compact](after-publisher-610.png) |
| Open AI security from Home. File detections still take priority. | ![Home warning, standard](after-home-960.png) | ![Home warning, compact](after-home-610.png) |
| Keep the install record. Remove affected skills in the original app. | ![Install record, standard](after-record-960.png) | ![Install record, compact](after-record-610.png) |

**Check this Mac**, selecting files or folders, watching for changes, comparing with a prior check, history, Finder, eligible quarantine actions, assistant setup, individual cancellations and both interface modes remain available. A directory link locks the entire-package checkbox on. A different link restores the ordinary package controls. Entering a publisher link only focuses the field. Results preserve the listing’s owner and repository so two copies with the same skill name remain distinguishable.

## Evidence and limits

[Vercel’s bulletin](https://vercel.com/kb/bulletin/security-bulletin-malicious-agent-skills-listed-on-skills-sh) describes manipulated rankings and a Windows payload. Vercel removed one hosting provider from the directory. Removing a listing does not remove local files. [JFrog’s research](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/) includes analyzed samples, related sources and a [catalog CSV](https://research.jfrog.com/leaderboardcoup-skills-sh-campaign-windows-infostealer-campaign-skills.csv). The checker never visits those campaign sites to obtain its definitions. No ranking, badge, package name, common hosting provider or repository suffix alone identifies malware.

| Local evidence | Action |
| --- | --- |
| 33 exact catalog hosts, one reported delivery relay and two analyzed GitHub repositories | Stop before contacting the reported destination, including on recognized redirects. |
| 14 additional GitHub repositories listed for review | Require review. An uncertain association cannot establish a malicious file. |
| 12 analyzed file fingerprints | Block a matching candidate. These include five ZIPs that also appear in the catalog. |
| 3,772 additional catalog fingerprints | Hold matching downloads for review. The catalog alone does not prove what each archive contains. |
| Two replacement helper fingerprints, a link mention, an install record, or suspicious instructions | Explain the specific evidence. A record can outlive a skill and cannot establish execution. Never delete it automatically. |

The [local snapshot](../../definitions/leaderboardcoup.json) is dated December 22, 2026. Of 3,778 CSV rows, 3,777 have a distinct SHA-256 digest. The one missing digest is omitted. Exact file comparisons cover 3,786 distinct values including helpers and replacement traces. `tests/qualification.py` records the bundled snapshot fingerprint. The CSV used for this review has SHA-256 `92a1388bf989743b7a282b5a1ef117684aa9a741a694a2450e6f02702390e35e`.

- **Local Checks & Privacy** also checks addresses against the bundled source list, fully offline. It cannot inspect packages, resolve redirects or check new reports. Open **AI security** for those checks.
- **Before download** the app compares the address locally. A supported skills.sh listing goes to the public GitHub tree and raw file services. The checker requires a single supported matching folder, a matching manifest name, a complete tree, regular files and matching blob identities. It refuses ambiguous names, redirects during listing resolution, oversized folders and changed files. It cannot verify the publisher. Directory results always stop before installation and retention.
- **After download** regular file scans compare exact analyzed and catalog fingerprints alongside ClamAV. The app reuses existing full-file fingerprints when available. Otherwise it checks ZIP headers and common package and helper formats up to 4 MiB. New Downloads are checked after arrival. Nothing guarantees interception before opening.
- **Installed skills** are checked in the [supported locations](../../README.md#read-the-installed-ai-report). Select additional projects, custom state directories, and archives explicitly. Linked folders, missing records, partial checks, unrecognized packaging, obfuscation and later changes can leave gaps. A clean document check does not cover linked resources.
- **Updates** to this fixed incident snapshot ship with app updates. The GitHub rules, signed threat.cafe reports and ClamAV definitions have [separate update paths](../../README.md#ai-skill-and-markdown-checks). No continuous leaderboard scrape, shell-history access, new background service or system-wide blocking is involved.

## Reproduce the checks

Run the [release checks](../release-qualification.md) on a Mac. The [engine](https://github.com/Mreiffy/mac-scanner/commit/afcd45b90ed8bb34a156301a88ed44be670ad495), [inert tests](https://github.com/Mreiffy/mac-scanner/commit/fab5eb1730ce677428483424402f606a40f72628), [UI](https://github.com/Mreiffy/mac-scanner/commit/ad62886123f8aa5c0eda06d6940e4b3d8c1195fa), [renamed archive checks](https://github.com/Mreiffy/mac-scanner/commit/84bd85357020255ac1f95c19b05a36c5e0f7bde1) and [publisher actions](https://github.com/Mreiffy/mac-scanner/commit/d2a667bd7db0bd7e94db89376b12ceb55a76dfe1) are separately reviewable. The test fixtures contain no live campaign downloads.

```sh
/usr/bin/python3 -B -m unittest discover -s tests -v
/usr/bin/python3 -I -B tests/qualification.py
xcrun swift tests/check-overview.swift "$PWD/ui" "$PWD/tests/overview.js"
```

Exercise the standalone build with its bundled Python as described in the [live workflow](../../.github/workflows/live-scan.yml). Synthetic positives and negative controls provide regression evidence. They do not estimate detection rates on real Macs.
