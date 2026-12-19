# Fernwatch for the Mac App Store

Fernwatch is the working name for the sandboxed edition. It has a separate bundle identifier, storage container and Xcode target. This is a development build. No App Store listing, sale, entitlement approval or independent certification is implied.

![Fernwatch running the native scanner view](fernwatch.png)

## What customers can use

| Capability | Fernwatch | Mac Scanner direct edition |
| --- | --- | --- |
| Local file and folder checks | User selects locations in the macOS picker | Quick, full, home and selected scans |
| Malware signatures | FreshClam checks daily, main and bytecode before each scan | Same three checks |
| AI skills | Select an unpacked skill folder. Bundled rules check Markdown through 2 MiB. | Local permission and instruction checks, plus preflight for public Markdown, repositories and ZIPs |
| Link and extension checks | Offline format and permission review | Same |
| Remediation | Confirm quarantine and restore in the original folder | Quarantine, restore, Trash and confirmed deletion |
| Reports | Last 30 in memory until quit | Local history on disk |
| Monitoring | Optional Pro subscription for one selected folder while open | Optional Downloads events, AI and startup checks while open and scheduled Quick Scan |
| Maintenance and software management | Excluded | Mac care, cleanup, uninstallation and updates |
| App updates | Mac App Store for distribution | Direct release checks |

Manual checks and recovery remain available without a subscription. All detections and Markdown warnings in a report are available in groups of 25. The list of skipped items includes up to 50 examples. Folder watch requires an explicit folder selection, including after relaunch. It responds to directory events, requires two stable observations at least 1.5 seconds apart and reconciles every 20 seconds. It skips common partial download names, links, directories, cloud placeholders and hidden files. Activity while the app is closed is outside its coverage. A file can open before it is inspected. Do not market the app as real-time prevention, a phishing blocker or a guarantee against compromise.

While Folder watch is active, definition failures retry after roughly 1, 5 and 15 minutes, respecting any later FreshClam cooldown. Folder watch shows pending checks and reports files still unchecked after three retries. Stopping Folder watch or quitting clears pending checks. Select the affected files for a manual scan.

## Build and validate

Use a Mac with full Xcode, the macOS 15 SDK or newer and network access. The deployment target is macOS 14.8 or later. Open `Fernwatch.xcodeproj` and select the shared Fernwatch scheme. For local checks without a distribution identity, run from the repository root.

```sh
tests/check-store-build.sh
tests/check-store-engine.sh
tests/check-store-billing.sh
```

The first command creates a universal test bundle in `build/Store/Build/Products/Release/Fernwatch.app` and verifies signatures and the exact sandbox entitlements. This local build is ad hoc signed. The second runs offline checks inside a separate sandbox once the package is cached. The third uses XCTest, StoreKitTest and a local test catalog. Its checkout path requires an Apple-verified Xcode test environment. No subscription is created in App Store Connect. Xcode’s Run action references the same catalog. Release bundles exclude test products, Python, the Mac care worker and login agents.

Run the [live workflow](https://github.com/Mreiffy/mac-scanner/actions/workflows/live-scan.yml) for signed database checks, harmless EICAR detection and recovery in temporary locations on both Mac architectures. The Mac build workflow also tests plan eligibility, file changes, restore conflicts and checksums. The StoreKit purchase simulation runs on Apple silicon because the test framework in the hosted Xcode 16.4 image lacks an Intel slice. Verify the Intel checkout flow separately in TestFlight. These are engineering checks. Do not derive a real-world detection rate from them.

### Packaging and review notes

- The app target requests App Sandbox, outbound networking and user-selected read/write access. Read/write is needed to move a confirmed detection and restore it. Quarantine requires access to the containing folder, a regular file with one hard link, and a same-volume move. An inaccessible or changed item cannot be moved on the strength of an earlier report.
- The build script checks the SHA-256 of Cisco Talos’s macOS package. It embeds freshclam and clamd as separate, sandbox-inheriting processes plus their runtime libraries and certificates. It never installs services or tools outside the bundle. Swift opens the selected files and sends read-only descriptors over a private Unix socket. The ClamAV process exits after the scan.
- Explain the official definition updates to App Review. ClamAV uses [bytecode signatures](https://docs.clamav.net/manual/Signatures/BytecodeSignatures.html). The Store edition configures the interpreter and official databases only. Have Apple review this design under guidelines 2.4.5 and 2.5.2. Do not represent the bytecode database as plain text. The app itself and bundled Markdown rules update through Store releases.
- Users can verify a free check by selecting a small local folder with ordinary documents. The first run downloads definitions. Select an unpacked Markdown example and review the separate warning section. Use Links & extensions to inspect a pasted address without visiting it. A subscription adds Folder watch. Review requires no developer-hosted login.

## Configure paid plans

The shared scheme uses local examples in `store/Fernwatch.storekit`. StoreKit supplies localized prices and transaction verification. Production prices, availability and Family Sharing require configuration by the account owner. Keep the three products in a single auto-renewable subscription group and match the periods. Do not enable billing until pricing, terms, support and continuing subscription value are approved.

| Product ID | Period | Example US price | Sharing |
| --- | --- | ---: | --- |
| io.github.mreiffy.fernwatch.pro.monthly | Month | $4.99 | Individual |
| io.github.mreiffy.fernwatch.pro.annual | Year | $29.99 | Individual |
| io.github.mreiffy.fernwatch.family.annual | Year | $49.99 | Family Sharing |

The app filters incompatible periods and hides the family product unless Apple reports it as shareable. Verify Apple's implications of enabling Family Sharing before making that decision. Test purchases, decline, pending approval, refunds, upgrades, expiration, sharing, offline behavior and Restore Purchases with an App Store sandbox account and TestFlight before release. Local StoreKit simulations do not establish production billing.

## Before submitting

1. **Rights and licensing.** Clear the working name and icon. Confirm ownership and distribution rights for the source, artwork and third-party components. Have qualified counsel assess ClamAV GPLv2, bundled dependencies and database terms against [Apple’s developer agreement](https://developer.apple.com/support/terms/apple-developer-program-license-agreement/), signing and end-user restrictions. Separate processes and public source alone do not resolve these questions. Arrange compliant distribution of corresponding source, modifications, build scripts and notices. If rights conflict, obtain appropriate permission or replace the engine before distributing. Review obligations for direct downloads too.
2. **Apple account.** Enroll in the [Apple Developer Program](https://developer.apple.com/programs/enroll/), register the final app ID, select the distribution team, and create the App Store Connect record and products. The account holder signs the [Paid Apps Agreement](https://developer.apple.com/help/app-store-connect/manage-agreements/sign-and-update-agreements/) and completes banking and tax forms. Keep all signing and payment credentials out of Git.
3. **Privacy and support.** Review [the privacy policy](privacy.md), [support](support.md), required-reason API use and the final privacy report for every bundled component. Confirm actual retention, contact details, third-party disclosures, storefronts, age rating and export compliance. Provide a monitored support route and a private way to report security concerns. Include the privacy policy in the listing as well as the app.
4. **Reliability and protection.** Test the signed app from a clean non-admin account on both Mac architectures. Exercise file picker consent, single files, external drives, partial coverage, large archives, no network, rate limiting, low disk space, cancellation, recovery after relaunch, inaccessible originals and expired subscriptions. Have an independent lab assess current Mac malware detection and false positives. Evaluate the safety of the final distribution package, maintain a supported ClamAV release and publish a response process. An engineering test pass is insufficient evidence for comprehensive protection claims.
5. **Distribution.** Use Xcode Product → Archive, validate the distribution-signed archive in Organizer, then use TestFlight before submission. Verify the app and nested helpers are signed by the intended team with the correct entitlements. Confirm the final [App Review Guidelines](https://developer.apple.com/app-store/review/guidelines/) and submit subscription products with the app if appropriate. No build script in this project uploads Fernwatch or changes a live storefront.

## Draft listing

**Fernwatch**

**Local file and skill checks**

Choose a file or folder to check for known malware on your Mac. Fernwatch checks ClamAV definitions before scanning, flags suspicious instructions in Markdown, and shows what it couldn’t inspect. Review browser extension permissions and see where a link points without opening it. You decide whether to quarantine a detection.

Optional Folder watch checks new and changed files in a folder you choose while the app is open. Scans can miss threats and do not prevent files from opening. Files stay on your Mac. Internet access is required for malware definition checks.
