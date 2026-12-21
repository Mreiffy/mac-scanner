# Mac Scanner 1.11.0 · build 18

This is a candidate for owner review. The direct Mac app and the sandboxed Fernwatch development build have different capabilities. Neither has independent antivirus certification.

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

Use disposable macOS accounts for live trials. No customer files or active malware are needed. The live job needs the official ClamAV update service and the public GitHub fixture. Run with the bundled Python for TOML coverage.

| Check | Acceptance |
| --- | --- |
| [Scan activity](https://github.com/Mreiffy/mac-scanner/issues/14) | The file sweep appears during inspection, stops on pause or cancellation and stays still with Reduce Motion. Verify live counts, queue controls, concurrent actions and the latest path at normal and minimum window sizes. |
| [Results](https://github.com/Mreiffy/mac-scanner/issues/15) | Only completed scans with checked files and no matches or skips show a clear result. Confirm the original file index after jumping to an unresolved match on a later page. Check rescan, quarantine, restore, skipped folders and update errors. |
| Local AI policy 2 and bundled rules 1 | Each of 16 synthetic cases triggers its expected reason. Twelve controls produce no warnings. The ZIP guide triggers review. Duplicate JSON keys cause incomplete coverage. |
| Remote preflight | A quoted instruction in a helper file stops installation. Failed refreshes, missing members and unsupported archives cannot return a clean verdict. |
| Downloads | A newly written local file triggers a check before periodic reconciliation. A failed update is retried. Disabling monitoring stops new checks. |
| Malware handling | Harmless EICAR test files trigger findings. Changing a previously clean file triggers reinspection. Quarantine, restore and recovery preserve file identity and contents. |
| Startup comparison | Mutation before confirmation rejects the save. Permission warnings remain visible after saving. No raw arguments or paths appear in the saved comparison. |
| Speed | Measure all 520 files in each trial without skips or detections. Split setup from inspection and confirm repeat scanning still catches a changed test file. |
| Updates | Invalid metadata, wrong architecture, checksum mismatch and ad hoc installer must fail. Exercise replacement and handoff on a disposable local copy. A real notarized upgrade is a separate release gate. |

### How to read the measurements

The [initial comparison](https://github.com/Mreiffy/mac-scanner/actions/runs/50513033850) alternated two connection methods on the same loaded ClamAV instance. Each trial scanned 512 small text files and eight small ZIPs. These are medians after a warmup with five trials per method. Both use the new dispatcher. The comparison isolates connection reuse. It cannot predict a full-disk scan or establish performance relative to another product.

| macOS 15 runner | Per-file socket | Reused socket | Engine load | Sampled peak worker + engine |
| --- | ---: | ---: | ---: | ---: |
| Apple silicon, one worker | 333.55 ms | 287.91 ms | 12.17 s | 1,641 MiB |
| Intel, two workers | 475.43 ms | 332.90 ms | 14.02 s | 1,524 MiB |

The separate 67-file check saw no flags on clean fixtures and detected the replacement EICAR file. Repeat inspection reverified all 67. The results are internal checks on small controlled inputs. Report variation and any regressions on later commits. Retest on physical Macs with large mixed folders, archives, battery use, limited memory and simultaneous scans. Include cold start, time to first result, wall time, memory, skips and UI latency.

## Limits and remaining gates

1. **Real-time scope.** Folder events prompt checks of settled files. Files may open before the check, and short-lived files may be missed. Comparing AI configurations every minute cannot intercept execution. A system-wide authorization client requires Apple's [Endpoint Security entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.endpoint-security.client), a provisioned signed build and device authorization. Validate approval, latency budgets, fail-safe behavior, compatibility and clean uninstall on dedicated Macs before making prevention claims.
2. **Update trust.** The app may check metadata once daily. Installation needs two decisions and a same-team Developer ID release. Verify two notarized releases on both architectures, plus rollback after launch failure, damaged, older and different-team bundles and a non-writable destination. Only the owner should publish. A local signature cannot test the successful distribution path. AI text rules use an HTTPS feed and local version checks. Policy code ships with the app. Document feed changes, test older clients and review each rules release. Protect the publishing account and branches.
3. **Independent assessment.** Give an independent Mac security lab the exact signed artifacts, hashes, engine configuration, definition timestamps, Mac versions, permissions and test protocol. Request detection, false-positive, response, resource-use and recovery results on representative current threats and benign software. Keep lab samples isolated from this repository. Require a reproducible report tied to the tested build and permission to cite it. EICAR and synthetic cases alone cannot establish effectiveness against current attacks.
4. **Commercial readiness.** The direct app remains usable locally without a paywall. In the [Store development edition](app-store.md), manual checks and recovery stay available. An optional plan unlocks AI change and new file monitoring for selected folders. Xcode models $4.99 monthly, $19 individually per year with a 14-day trial and $39 per year with Family Sharing. These are pricing experiments. Check willingness to pay, support cost, rights to redistribute ClamAV components, privacy declarations, signed sandbox transactions and App Review before selling. A business price of $4.99 per device per month is a hypothesis only. There is no enterprise service, device management or customer data collection.

## Tracking

[AI protection #6](https://github.com/Mreiffy/mac-scanner/issues/6) · [Downloads #7](https://github.com/Mreiffy/mac-scanner/issues/7) · [Performance #8](https://github.com/Mreiffy/mac-scanner/issues/8) · [Startup review #9](https://github.com/Mreiffy/mac-scanner/issues/9) · [App updates #10](https://github.com/Mreiffy/mac-scanner/issues/10) · [Release evidence #11](https://github.com/Mreiffy/mac-scanner/issues/11)
