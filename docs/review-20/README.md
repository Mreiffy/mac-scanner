# Mac Scanner 1.13.0 · build 20 review

[Owner review #13](https://github.com/Mreiffy/mac-scanner/pull/13) · [Qualification procedure](../release-qualification.md) · [Build 19 history](../review-19/)

These screenshots use the bundled interfaces from [build 19](https://github.com/Mreiffy/mac-scanner/commit/02b9efd968785679c5aebe6a0701c89963311093) and [build 20](https://github.com/Mreiffy/mac-scanner/commit/05ff1f1486288f825caeedd77e413f7d16d262b1) with sample data in an isolated browser. They show the content area. The native title bar, version footer, permission prompts and confirmation sheets are tested separately on macOS.

## Start from the Scanner page

All four scan scopes, folder selection and **Scan before opening** remain available. **Check a download** takes a public file link. Both checks leave the file closed.

| Build 19 | Build 20 |
| --- | --- |
| ![Previous Scanner page](scanner-19.webp) | ![New Scanner page with a checked download action](scanner-20.webp) |

## Decide what to save

Paste a direct public link. The Mac app checks a private copy and shows the final host, name and size. A clean check lets you discard the copy or request a save. macOS asks for confirmation. A positive or incomplete result offers no save action. The separate Downloads watch starts after files arrive.

| Enter a link | Review the checked copy |
| --- | --- |
| ![URL and transfer limits](download-20.webp) | ![Source, name, size and actions](decision-20.webp) |

| Narrow layout with a decision | Narrow layout with a detection |
| --- | --- |
| ![Save or discard](compact-20.webp) | ![Threat detected with no save action](blocked-20.webp) |

## See a newly reported risk

The same synthetic connection contains a sample package version in both screenshots. Build 20 also checks a synthetic known-bad report for that version. In the app, the real reports come from the signed [threat.cafe feed](https://threat.cafe/developers/) under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). A package reference alone does not establish that a program ran. The app keeps the connection details and instructions on this Mac.

| Build 19 | Build 20 |
| --- | --- |
| ![Previous local permission review](ai-report-19.webp) | ![Reported package and review action](ai-report-20.webp) |

Some signed reports cover a package name without specifying a release. In this second example, the version falls outside the sample exact match. The [name-only warning](https://github.com/Mreiffy/mac-scanner/issues/28) asks you to check the publisher and release. It leaves the actual version’s safety unresolved.

| Build 19 | Build 20 |
| --- | --- |
| ![Earlier view of the second sample version](ai-name-19.webp) | ![Package name warning with no version claim](ai-name-20.webp) |

## Confirm a protection check

Expand **Threat definitions**. Look for all three ClamAV versions, the project rule version and the signed package reports. Use **Refresh protection** to retry an incomplete update. A provider cooldown may delay the next attempt.

| Build 19 | Build 20 |
| --- | --- |
| ![Earlier definition details](definitions-19.webp) | ![Versions and last checks by source](definitions-20.webp) |

![Expired reports with a retry action](expired-20.webp)

## Check the app version separately

The app menu still has its manual check and daily preference. The Scanner page now shows the last release check. In a local build, threat definitions still refresh while application replacement stays manual. A writable notarized installation has a separate, opt-in **Install on quit** setting.

| Build 19 | Build 20 |
| --- | --- |
| ![Previous scan settings](updates-19.webp) | ![Installed version, public release check and update policy](updates-20.webp) |

## Review coverage

Across six viewport sizes from 320 to 1,280 pixels, 351 screen comparisons passed horizontal overflow checks. Nineteen interactions included scan pause and cancellation, independent AI review, report actions, stale data, retry and download decisions. Separate offline checks covered reduced motion and the standard animation. These tests used example data. The native jobs exercise WebKit, ClamAV, signed report verification, quarantine and installation on both Mac architectures.
