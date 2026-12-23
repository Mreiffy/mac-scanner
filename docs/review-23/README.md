# Guided setup and Advanced mode

[Issue #39](https://github.com/Mreiffy/mac-scanner/issues/39) · [Previous build #36](https://github.com/Mreiffy/mac-scanner/pull/36) · [Notifications](https://github.com/Mreiffy/mac-scanner/commit/64c54cd71b2cfc349e747750f9cceca4c7e13ee5) · [Views and login](https://github.com/Mreiffy/mac-scanner/commit/5a814f858077e9a97c2d784916ca6be67ad389f9) · [WebKit tests](https://github.com/Mreiffy/mac-scanner/commit/d8ecdc8b53cad3f8ae855f981ed89e1e5e723807) · [Consent visibility](https://github.com/Mreiffy/mac-scanner/commit/0dac48352291bc7ae069b13d10aba9287bc1a547)

The screenshots show the direct app's WebKit content with example settings and reports. The native title bar, version footer and macOS permission prompts are outside this view. Open a screenshot for the full image.

## First launch before and after

| 1.15.0 (22) | 1.16.0 (23) Simple view |
| --- | --- |
| ![Previous Scanner at 960 × 616](before-960.png) | ![Home at 960 × 616](simple-960.png) |
| ![Previous Scanner at 610 × 402](before-610.png) | ![Home at 610 × 402](simple-610.png) |

## Set up once and know when to act

| View | Standard | Compact |
| --- | --- | --- |
| Confirm the choices | ![Setup](setup-960.png) | ![Compact setup](setup-610.png) |
| Fix a permission | ![Downloads denied](denied-960.png) | ![Compact Downloads denied](denied-610.png) |
| Check what is on | ![Active checks](active-960.png) | ![Compact active checks](active-610.png) |
| Review a detection | ![File warning](warning-960.png) | ![Compact file warning](warning-610.png) |
| Change one setting | ![Individual settings](settings-960.png) | ![Compact settings](settings-610.png) |
| Open the full scanner | ![Advanced](advanced-960.png) | ![Compact Advanced](advanced-610.png) |

## When a threat update fails

The [original panel](https://github.com/Mreiffy/mac-scanner/commit/4e63356e8dcae3e83ff322b1532895ffdba93c47) could focus a button below the window. [Issue #43](https://github.com/Mreiffy/mac-scanner/issues/43) moves the [action and retry advice](https://github.com/Mreiffy/mac-scanner/commit/328323de324f583adf861478a056defc1ee2a1e3) above technical details. These are two views of the same sample network error in build 23.

| Shortcut | Before | After |
| --- | --- | --- |
| Home → Review updates, 610 × 402 | ![Compact window with the retry action below the visible area](updates/before-review-610.png) | ![Compact window with refresh and connection advice](updates/after-review-610.png) |
| Advanced → Threat definitions, 960 × 616 | ![Previous details before the refresh action](updates/before-advanced-960.png) | ![Refresh action above database details](updates/after-advanced-960.png) |

The [WebKit checks](https://github.com/Mreiffy/mac-scanner/commit/c754695ce11b95d66349cb1e26cc0aa19a5b23e0) run at both sizes. They also check the menu bar shortcut, long messages, service cooldowns, recovery and focus on progress when an update is running. Only pressing **Refresh protection** requests a refresh. The provider can require a wait before the next attempt.

## Where the existing controls went

| Workflow | Simple | Advanced |
| --- | --- | --- |
| Quick, recent, full, folders, external drives, Finder selection, scan before opening and checking a download link | Three shortcuts on Home and the complete Scanner screen | Opens on Scanner with all choices |
| History, findings, coverage, quarantine, restore and delete | Scan history and Quarantine. Scan details opens the timing, paths and database information. | Same actions with extra database and worker information in the details heading |
| AI reviews, watch, connection information, URL and package checks | AI security | AI security |
| Definitions, rules, engine memory, menu bar watches, login, daily scan, app updates and install consent | Home status rows, Manage checks and Scanner | Also available from shortcuts below the scan controls |
| Startup, local link and extension checks, Mac care, cleanup, storage, apps, uninstallation and performance | More tools | Full navigation |
| Progress, queue, pause, cancel, concurrent work, unsaved results and earlier findings | Activity, Scanner and Scan history | Same controls and running tasks |

## When only AI updates are delayed

During qualification, a source rate limit and a temporary interruption to the signed AI report service each stopped a remote skill check. Retention remained unavailable. [Issue #45](https://github.com/Mreiffy/mac-scanner/issues/45) covers the [status change](https://github.com/Mreiffy/mac-scanner/commit/9254121e345197f00c94d808cde774f04fe8f094) and [regression checks](https://github.com/Mreiffy/mac-scanner/commit/298cb7c194243cdbd292dcec3e29a689ae283005). These sample screens show a delayed AI report while the last antivirus check is recent.

| Mac window | Before | After |
| --- | --- | --- |
| Standard | ![Generic retry message](updates/before-ai-960.png) | ![AI retry and time of the virus check](updates/after-ai-960.png) |
| Compact | ![Previous generic message in a narrow window](updates/before-ai-610.png) | ![AI guidance with both actions visible](updates/after-ai-610.png) |

The Home view prioritizes setup, permissions, missed files and findings over this delay. Check **Threat updates** for details. If the virus definitions are also missing, stale or unavailable, Home does not present the issue as limited to AI. No verification or retry rules changed.

## Verification and rollback

Run the Mac build followed by `tests/check-window.sh`. Its isolated WebKit instance runs [setup scenarios](../../tests/overview.js) without a real message handler. The native window then exercises the production bridge with a disposable home and deterministic workers. The isolated tests cover initial setup, cancel, unchecked choices, recovery, missing or stale definitions, duplicate submissions, registration failure, remaining findings and running work. The visual review includes a suspended WebKit animation clock. Permission fixtures cannot establish notification delivery, real login startup or morning scheduling on a signed release.

For a signed candidate, test macOS approval and refusal one at a time in a disposable account. Confirm that a denied check offers the correct settings, then grant access and return to Home. Sign out and back in with a watch enabled. Look for the menu bar shield. Close the window and check an inert test file, then verify a scheduled quick scan and a private warning. Quit and confirm that the watches stop. A separately enabled schedule continues until turned off.

To go back to the previous workflow, select Advanced. To undo setup, turn off the chosen switches in Manage checks and Mac Scanner updates. Before reverting the code, disable the watches, login, schedule and notifications in build 23. Revert the feature on a branch and build with a new, higher build number. Preserve the existing scan data and vault. Do not force a downgrade past installer checks.
