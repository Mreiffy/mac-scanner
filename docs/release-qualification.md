# Mac Scanner 1.20.2 · build 29

Quick scans stopped on a Mac with several files over 500 MB in Downloads. ClamAV closes a session 120 seconds after it receives a file, and the app also allows a file 120 seconds. A file near that limit lost its connection during the check, or the next file did, and the whole scan failed. Both errors were reproduced with ClamAV 1.5.5 and a shorter timeout.

Sessions now stay open for longer than any file. A lost connection is retried once. If a file still can't be finished, it is listed as not checked and the scan continues. If the engine itself stops, the scan fails and shows the engine's last message.

Before distribution, run a quick scan on a Mac with several archives over 500 MB in Downloads.

# Mac Scanner 1.20.1 · build 28

[Storage review](review-27/)

A trial of build 27 on a full Mac found that it ignored space macOS frees by itself, explained less than half of the disk and treated Git cleanup as recent work. This build uses the same available space figure as Finder and lists every other large folder once. It reads the date of the last Git log entry, and says when the Trash can't be measured.

# Mac Scanner 1.20.0 · build 27

[Storage review](review-27/)

The Storage page measures known large folders, including hidden ones, and groups them by what a person can do about them. Home shows free space and warns when it is low. Folders move to the Trash through the existing native confirmation and identity checks. A saved review cannot add a location the app does not already allow. The check starts only when someone asks for it, and it adds no network requests.

The [Mac build](https://github.com/Mreiffy/mac-scanner/actions/workflows/macos.yml) moves a disposable package folder to the Trash and confirms that the task's code stays. Before distribution, test on a Mac with a large home folder. Include the macOS permission questions, cancelling, a folder that changes during the confirmation, and emptying the Trash.

# Mac Scanner 1.19.0 · build 26

[What the checks detect](detection.md) · [Before and after](review-26/)

This build replaces most of the AI text matching with rules that read context, adds a high concern level and shows line numbers. It covers Windsurf, Gemini CLI and GitHub Copilot, looks inside launch commands and reviews shell profiles. Home shows high concern AI and startup items. The automatic skill checks and link checker use the same rules. It adds no network requests or permissions. The remote rule feed is unchanged, so earlier builds keep working. Line numbers stay out of saved history, comparisons and assistant responses.

A comparison saved by an earlier build stays valid. Files from newly covered tools appear as first seen, not as new installs.

Measured with inert text on Linux with Python 3.9 and 3.13. The setup and Home scenarios also ran in Chrome at three widths. Those checks don’t replace the native tests. Before installing or distributing this build, run the [Mac build](https://github.com/Mreiffy/mac-scanner/actions/workflows/macos.yml) and [standalone workflow](https://github.com/Mreiffy/mac-scanner/actions/workflows/live-scan.yml) on the candidate revision. No app Swift source changed.

## Mac Scanner 1.18.0 · build 25

[Automatic skill checks #50](https://github.com/Mreiffy/mac-scanner/issues/50) · [Staging review](review-25/) · [Owner review #47](https://github.com/Mreiffy/mac-scanner/pull/47)

The direct app adds event-driven checks in Downloads and optional, independently approved assistant connections. Validate both architectures with isolated profiles. Check the opt-in and cancellation paths, receipt privacy, unrelated settings and hooks, opt-out and app removal. Use the harmless test request and the pinned public fixture. Verify that the pending command stays paused even after a successful inspection.

Before distribution, verify the actual approval flow with current local Claude Code and Codex versions in disposable accounts, including a disabled or managed profile. Test Downloads consent, closing the window, quit, login, wake and notifications. Confirm the signed app survives an upgrade with the connection intact. Synthetic hook events and local signatures do not establish host trust or public release readiness.

## Mac Scanner 1.17.0 · build 24

[Reported skills #48](https://github.com/Mreiffy/mac-scanner/issues/48) · [Staging review](review-24/) · [Owner review #47](https://github.com/Mreiffy/mac-scanner/pull/47)

The direct app adds checks for reported sources, copied skill listings, matching archives, helper scripts and install records. The Store edition is separate. For each architecture verify the packaged snapshot, integration, local checks, and the existing live clean and detection controls. Use inert fixtures for the incident tests. No test needs to visit a reported source.

## Mac Scanner 1.16.0 · build 23

[Setup and mode review](review-23/) · [Guided protection #39](https://github.com/Mreiffy/mac-scanner/issues/39) · [Installer readiness #40](https://github.com/Mreiffy/mac-scanner/issues/40)

The direct app adds a Simple home screen, explicit setup, optional private notifications and Advanced scanner shortcuts. The separate Store build is unchanged. The WebKit permission fixtures exercise denial, recovery and user choices without registering a login item or changing system permissions. Before distribution, test consent, login startup, wake, a scheduled scan, notification delivery and updater trust on signed builds of both architectures. No local test signature establishes public distribution readiness.

## Mac Scanner 1.15.0 · build 22

[Issue #37](https://github.com/Mreiffy/mac-scanner/issues/37) · [Feature PR #38](https://github.com/Mreiffy/mac-scanner/pull/38) · [Owner review #36](https://github.com/Mreiffy/mac-scanner/pull/36) · [Before and after](review-22/)

The direct Mac app distinguishes skipped items, pending detections and files already handled. [Report actions](https://github.com/Mreiffy/mac-scanner/commit/91dab8c3c8cedbf589b955e03cd6895259a8ab44) keep the original finding index. [AI review](https://github.com/Mreiffy/mac-scanner/commit/0cad7e7432ddf0a873daa51b43f7f884df0e1d7b) shows package names and exact pins from verified reports in the current view, with separate language for a report without a version. This adds no new background work, permissions or persistent history fields.

The first [Mac build](https://github.com/Mreiffy/mac-scanner/actions/runs/51080766838) and [detection and recovery workflow](https://github.com/Mreiffy/mac-scanner/actions/runs/51081054445) target [c8926b5](https://github.com/Mreiffy/mac-scanner/commit/c8926b5977455d8a6e5cb84624958d1fd1cd6825). The [final UI](https://github.com/Mreiffy/mac-scanner/commit/a87048c9a49431f2905a55cfa463205b490ddc6e) clarifies the global activity label and file-reference guidance. The local WebKit review covered 30 synthetic views at normal and compact sizes. Browser checks covered six window sizes. The PRs link the final integration results. Verify both architectures at the candidate revision before distribution. Local test signing does not establish notarization, independent malware detection rates or App Store readiness.

## Mac Scanner 1.14.0 · build 21

See the [build 21 review](review-21/) for background work, installed AI coverage, before-and-after images and verification steps for [#32](https://github.com/Mreiffy/mac-scanner/issues/32) and [#33](https://github.com/Mreiffy/mac-scanner/issues/33). The prior measurements below apply to the builds named in each section. A local test signature does not qualify this build for public distribution.

## Mac Scanner 1.13.0 · build 20

This is a candidate for owner review. The direct Mac app and the sandboxed Fernwatch development build have different capabilities. Neither has independent antivirus certification.

[Owner review #13](https://github.com/Mreiffy/mac-scanner/pull/13) · [Before and after](review-20/) · [Mac build and native tests](https://github.com/Mreiffy/mac-scanner/actions/runs/50924861919) · [Standalone and sandboxed live checks](https://github.com/Mreiffy/mac-scanner/actions/runs/50924861122)

The linked jobs target [3e1c024](https://github.com/Mreiffy/mac-scanner/commit/3e1c024e994c7d72e933cf1c408126b1656af459). See #13 for the final integration commit and checks. Production approval and merging remain with the owner. The local installer uses an ad hoc signature. No billing, notarized release or production deployment is enabled by these tests.

## Evidence a reviewer can reproduce

Run these checks at the exact candidate commit. The [Mac build](https://github.com/Mreiffy/mac-scanner/actions/workflows/macos.yml) exercises the Mac app, local storage, the native window, installation handoff and sandboxed edition. The [standalone workflow](https://github.com/Mreiffy/mac-scanner/actions/workflows/live-scan.yml) assembles both architectures from pinned downloads. Its job summaries include the engine, Python, app, rule and database versions, test counts, phase durations and sampled memory. Retain the run links with the release decision. A failed or interrupted job is incomplete evidence.

```sh
python3 -m unittest discover -s tests
python3 -I -B tests/qualification.py
./build-mac.sh
./tests/check-window.sh
packaging/standalone.sh --local
app="build/local-$(uname -m)/Mac Scanner.app"
"$app/Contents/Resources/runtime/python/bin/python3" -I -B tests/qualification.py "$app"
"$app/Contents/Resources/runtime/python/bin/python3" -B tests/live_scan.py "$app"
```

Use disposable macOS accounts for live trials. No customer files or active malware are needed. The live job needs the official ClamAV update service, the signed threat.cafe feed and public GitHub fixtures. An upstream rate limit means that check is incomplete. Record the result and retry later. Run with the bundled Python for TOML coverage.

| Check | Acceptance |
| --- | --- |
| [Background updates #23](https://github.com/Mreiffy/mac-scanner/issues/23) | Backdate only the receipts in a disposable test home. Verify a fresh comparison, no duplicate downloads on a second poll, recovery from an outage and no new scan history. Check a forced refresh during a scan. |
| [AI reports #24](https://github.com/Mreiffy/mac-scanner/issues/24) | Verify the publisher signature, reject a modified copy and refuse rollback. An expired feed can add warnings offline but cannot authorize keeping a skill. Check a new match in an unchanged file, redacted history and package member warnings. |
| [Package references #28](https://github.com/Mreiffy/mac-scanner/issues/28) | Compare a literal version, a name-only report and a similarly named control using inert text. Verify distinct reason codes, scoped names, structured dependencies and unversioned launcher arguments. Confirm a name-only match stops retention and that offline history omits package names. |
| [Checked downloads #25](https://github.com/Mreiffy/mac-scanner/issues/25) | Check that the file is absent from Downloads before approval. Verify exact saved bytes, owner-only permissions and the macOS quarantine mark. Decline, cancel, expire, corrupt and duplicate a download. No refused item may replace an existing file. |
| [App updates #26](https://github.com/Mreiffy/mac-scanner/issues/26) | Exercise release absence, a rate limit and failure recovery. Reject local builds in both installer modes. Test the closed-app swap separately with disposable copies, a busy scanner, an app that reopened and verification failure after replacement. |
| [Staging review #27](https://github.com/Mreiffy/mac-scanner/issues/27) | Compare the content and controls against build 19. Check both architectures, the exact staging head, update consent, narrow windows, reduced motion and a clean in-place handoff. |
| [Scan activity](https://github.com/Mreiffy/mac-scanner/issues/14) | The file sweep appears during inspection, stops on pause or cancellation and stays still with Reduce Motion. Verify live counts, queue controls, concurrent actions and the latest path at normal and minimum window sizes. |
| [Results](https://github.com/Mreiffy/mac-scanner/issues/15) | Only completed scans with checked files and no matches or skips show a clear result. Confirm the original file index after jumping to an unresolved match on a later page. Check rescan, quarantine, restore, skipped folders and update errors. |
| Local AI policy 5 and bundled rules 1 | The bundled interpreter detects all 20 synthetic cases with no warnings on 15 controls. The ZIP guide triggers review. Duplicate JSON keys cause incomplete coverage. |
| [Reported skills #48](https://github.com/Mreiffy/mac-scanner/issues/48) | Reject known sources before a connection. Hold listing checks even when contents look clean. Stop on a mismatched name, ambiguous or truncated tree, changed helper or redirected listing lookup. Verify local install records, absence of private values from history, a renamed ZIP, and a normal Word document. |
| [AI changes #16](https://github.com/Mreiffy/mac-scanner/issues/16) | Add Calendar, then Notes in the same settings file. Detect the second connection and a later permission change in all three test locations. Require a fresh read before showing a name, saving a comparison or moving an eligible file to Quarantine. Preserve warnings. Shared settings require manual review. |
| [History #21](https://github.com/Mreiffy/mac-scanner/issues/21) | With monitoring enabled, keep up to 30 distinct check summaries. Verify that repeats do not add entries and that settings, file paths and connection names stay out of history. Clearing history leaves the comparison and warnings intact. Show the date of the last successful rule check for the loaded rules. |
| [Preflight #22](https://github.com/Mreiffy/mac-scanner/issues/22) | A quoted instruction in a helper file stops installation. Show the affected member and source in the direct app. Keep untrusted file labels as plain text and out of the default assistant report. Failed refreshes, missing members and unsupported archives cannot return a clean verdict. |
| [Monitoring #17](https://github.com/Mreiffy/mac-scanner/issues/17) | Close the window during a watch, add a test download, confirm inspection and reopen from the menu bar. Check pending login approval, wake, disabled monitoring and intentional quit. A closed window can keep the app running. Quitting stops the watches. |
| [Store development edition #19](https://github.com/Mreiffy/mac-scanner/issues/19) | In selected folders, verify new files, changed AI connections and incomplete coverage. End both watches when entitlement expires. Keep manual checks and recovery free. Exercise the local subscription catalog on Apple silicon. Both architectures run the entitlement and recovery checks. |
| Downloads | A newly written local file triggers a check before periodic reconciliation. A failed update is retried. Disabling monitoring stops new checks. |
| Malware handling | Harmless EICAR test files trigger findings. Changing a previously clean file triggers reinspection. Quarantine, restore and recovery preserve file identity and contents. |
| Startup comparison | Mutation before confirmation rejects the save. Permission warnings remain visible after saving. No raw arguments or paths appear in the saved comparison. |
| [Speed #18](https://github.com/Mreiffy/mac-scanner/issues/18) | Measure all 520 clean inputs per warm trial. Use the 4,096-file test to time whole checks after releasing the engine. Reinspect a changed data fork and a changed resource fork. Require zero skips. |
| [Local installation and updates #20](https://github.com/Mreiffy/mac-scanner/issues/20) | Reject a damaged, downgraded or changed staged app, including changes during an active scan. Recheck the Desktop alias and app identity after a local handoff. Automatic installation requires Developer ID and notarization. Test that path separately before distribution. |

### Signed report checks

The build 20 check of [threat.cafe](https://threat.cafe/developers/) snapshot 107 ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)) used inert text and configuration examples. After native signature verification the scanner recognized 376 npm and 52 PyPI version pins, 53 npm name-only reports and four GitHub repository references. All 53 bare names in ordinary prose avoided the package warning. No reported package was fetched or run.

In an isolated profile, add a valid signed snapshot between two reviews of the same test document. The first review without reports must show incomplete report coverage. The second review must identify a newly reported reference, even without a file change. An identical third review should add no duplicate event. Check that the activity record excludes the name. These counts describe one snapshot and will change as the feed updates.

### Earlier whole Quick scan measurements

[Build 19 on macOS 15.8.3](https://github.com/Mreiffy/mac-scanner/actions/runs/50907327128) used ClamAV 1.5.5, daily database 28218, and a private tree of 4,096 small text files in 64 directories (15,646,720 bytes). The test calls the Quick scan worker with the fixture as its root, with definitions already on disk. Timings include an update check, engine loading if needed, inspection and reporting. Each cell is one observation. The test closes the engine before each run while keeping the app session and its clean-file index.

| Runner | First check | Engine load within first check | Unchanged repeat | Repeat after two changes |
| --- | ---: | ---: | ---: | ---: |
| [Apple silicon](https://github.com/Mreiffy/mac-scanner/actions/runs/50907327128/job/157142795082) | 47.508 s | 14.455 s | 0.358 s | 14.577 s |
| [Intel](https://github.com/Mreiffy/mac-scanner/actions/runs/50907327128/job/157142794577) | 40.055 s | 14.766 s | 0.606 s | 14.098 s |

The unchanged repeat re-read and hashed all 4,096 data forks. The last run reverified 4,094 and reloaded ClamAV for the remaining files. Both runners detected both harmless EICAR fixtures, including one written only to the resource fork. All six checks inspected 4,096 files with zero skips. The separate 67-file check sampled peak worker and engine memory of 1,662 MiB on Apple silicon and 1,564 MiB on Intel.

Cold checks still pay for loading the engine. The repeat benefit requires unchanged content and definitions and a retained in-memory index. Full scans and custom selections always use the engine. The table compares different states of the same build. It cannot measure an improvement over build 18 or predict the duration of a full scan on a customer's Mac.

### Warm connection measurements

The [initial comparison](https://github.com/Mreiffy/mac-scanner/actions/runs/50513033850) alternated two connection methods on the same loaded ClamAV instance. Each trial scanned 512 small text files and eight small ZIPs. These are medians after a warmup with five trials per method. Both use the new dispatcher. The comparison isolates connection reuse. It cannot predict a full-disk scan or establish performance relative to another product.

| macOS 15 runner | Per-file socket | Reused socket | Engine load | Sampled peak worker + engine |
| --- | ---: | ---: | ---: | ---: |
| Apple silicon, one worker | 333.55 ms | 287.91 ms | 12.17 s | 1,641 MiB |
| Intel, two workers | 475.43 ms | 332.90 ms | 14.02 s | 1,524 MiB |

In the linked build 19 run, the same warm comparison measured 497.76 ms per-file versus 430.22 ms with reuse on Apple silicon and 469.44 ms versus 384.81 ms on Intel. The separate 67-file check saw no flags on clean fixtures and detected a replacement EICAR file. The results are internal checks on small controlled inputs. Report variation and any regressions on later commits. Retest on physical Macs with large mixed folders, archives, battery use, limited memory and simultaneous scans. Include cold start, time to first result, wall time, memory, skips and UI latency.

## Limits and remaining gates

1. **Real-time scope.** Folder events prompt checks of settled files. Files may open before the check, and short-lived files may be missed. Comparing AI configurations every minute cannot intercept execution. A system-wide authorization client requires Apple's [Endpoint Security entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.endpoint-security.client), a provisioned signed build and device authorization. Validate approval, latency budgets, fail-safe behavior, compatibility and clean uninstall on dedicated Macs before making prevention claims.
2. **Update trust.** The app can check for public releases daily and retry connection failures after an hour. Default installation needs two decisions and a same-team Developer ID release. Separately test opt-in installation after quitting, consent withdrawal, a reopened app, a withdrawn release and rollback after final verification. Verify two notarized releases on both architectures, plus rollback after launch failure, damaged, older and different-team bundles and a non-writable destination. Only the owner should publish. A local signature cannot test the successful distribution path. AI text rules use an HTTPS feed and local version checks. Policy code ships with the app. Document feed changes, test older clients and review each rules release. Protect the publishing account and branches.
3. **Independent assessment.** Give an independent Mac security lab the exact signed artifacts, hashes, engine configuration, definition timestamps, Mac versions, permissions and test protocol. Request detection, false-positive, response, resource-use and recovery results on representative current threats and benign software. Keep lab samples isolated from this repository. Require a reproducible report tied to the tested build and permission to cite it. EICAR and synthetic cases alone cannot establish effectiveness against current attacks.
4. **Commercial readiness.** The direct app remains usable locally without a paywall. In the [Store development edition](app-store.md), manual checks and recovery stay available. An optional plan unlocks AI change and new file monitoring for selected folders. Xcode models $4.99 monthly, $19 individually per year with a 14-day trial and $39 per year with Family Sharing. These are pricing experiments. Check willingness to pay, support cost, rights to redistribute ClamAV components, privacy declarations, signed sandbox transactions and App Review before selling. A business price of $4.99 per device per month is a hypothesis only. There is no enterprise service, device management or customer data collection.

## Proposed paid pilot

After the distribution and safety gates pass, invite 20 consenting people who frequently install third-party skills. Offer the individual 14-day trial with the renewal price visible before signup. Ask which change they investigated, what was missed and whether an alert was confusing. Keep participation voluntary. Do not request configuration files, connection names or file contents. A possible next step is a larger trial if five choose to pay and four are still using monitoring after 30 days. Those are proposed decision thresholds. No customer trial has run and this sample could not establish market demand.

## Earlier work

[AI protection #6](https://github.com/Mreiffy/mac-scanner/issues/6) · [Downloads #7](https://github.com/Mreiffy/mac-scanner/issues/7) · [Performance #8](https://github.com/Mreiffy/mac-scanner/issues/8) · [Startup review #9](https://github.com/Mreiffy/mac-scanner/issues/9) · [App updates #10](https://github.com/Mreiffy/mac-scanner/issues/10) · [Release evidence #11](https://github.com/Mreiffy/mac-scanner/issues/11)
