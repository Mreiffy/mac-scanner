# Reading scan results in Mac Scanner 1.15.0

[Issue #37](https://github.com/Mreiffy/mac-scanner/issues/37) · [Changes in #38](https://github.com/Mreiffy/mac-scanner/pull/38) · [Owner review #36](https://github.com/Mreiffy/mac-scanner/pull/36) · [Verification guide](../release-qualification.md)

These are native macOS WebKit screenshots of the direct Mac app, captured with synthetic reports. Each pair uses the same example in [build 21](https://github.com/Mreiffy/mac-scanner/tree/cdddea7358dab1e9895d6fd1b006f168f3c5ea52) and [build 22](https://github.com/Mreiffy/mac-scanner/tree/a87048c9a49431f2905a55cfa463205b490ddc6e). No user history, files or live detections appear in the examples. The package names and versions are fictional. Screenshots establish layout and wording. Detection, file handling and update tests run separately.

## What changed

- Reports distinguish pending findings, skipped items and completed actions. The activity menu covers all scans, including scans outside a history filter.
- AI security keeps the cause of an incomplete check close at hand. A cited package and version come from validated report data. A name alone never identifies a harmful version. The added package labels stay out of saved AI summaries, comparisons and assistant responses.
- Users still choose whether to isolate, restore, remove or rescan a file. A shortcut only moves focus. File identity checks and native confirmations remain in place.

## Before and after

Open an image to see the full capture. The compact pair is 610 × 426. The other pairs are 960 × 616.

### One file isolated, three items unchecked

The three outstanding items lead the report. Their reasons appear before the file that is already in Quarantine.

| 1.14.0 (21) | 1.15.0 (22) |
| --- | --- |
| [![Before · One file isolated, three items unchecked](07-combined-21.png)](07-combined-21.png) | [![After · One file isolated, three items unchecked](07-combined-22.png)](07-combined-22.png) |

### A detection in a small window

Review flagged file is visible at 610 × 426. It goes directly to the unresolved file, including on later pages of long reports.

| 1.14.0 (21) | 1.15.0 (22) |
| --- | --- |
| [![Before · A detection in a small window](09-compact-21.png)](09-compact-21.png) | [![After · A detection in a small window](09-compact-22.png)](09-compact-22.png) |

### The same issue appears again

The same unresolved check returns as a small, visible link. See why goes directly to the affected file.

| 1.14.0 (21) | 1.15.0 (22) |
| --- | --- |
| [![Before · The same issue appears again](12-repeat-21.png)](12-repeat-21.png) | [![After · The same issue appears again](12-repeat-22.png)](12-repeat-22.png) |

### A reported package in a document

The warning names the document, registry, example package and version to avoid. A reference in text does not establish that the package is installed.

| 1.14.0 (21) | 1.15.0 (22) |
| --- | --- |
| [![Before · A reported package in a document](14-reported-21.png)](14-reported-21.png) | [![After · A reported package in a document](14-reported-22.png)](14-reported-22.png) |

### Inside Quarantine

The name and original location come first. Leave the file here, inspect the detection, or use the existing confirmation to restore or permanently delete it.

| 1.14.0 (21) | 1.15.0 (22) |
| --- | --- |
| [![Before · Inside Quarantine](06-vault-21.png)](06-vault-21.png) | [![After · Inside Quarantine](06-vault-22.png)](06-vault-22.png) |

### An update failed before scanning

It’s clear that the scan never started. Check your connection and retry. The full diagnostic remains in Scan details.

| 1.14.0 (21) | 1.15.0 (22) |
| --- | --- |
| [![Before · An update failed before scanning](08-update-21.png)](08-update-21.png) | [![After · An update failed before scanning](08-update-22.png)](08-update-22.png) |

### A download needs review

The reason and the limits of this check are visible together. Wait to install until you’ve checked the separate file.

| 1.14.0 (21) | 1.15.0 (22) |
| --- | --- |
| [![Before · A download needs review](18-url-review-21.png)](18-url-review-21.png) | [![After · A download needs review](18-url-review-22.png)](18-url-review-22.png) |

### Reviewing optional cleanup

Two files total 132 MiB. Review them individually. Nothing starts selected, and items in the Trash still take up space.

| 1.14.0 (21) | 1.15.0 (22) |
| --- | --- |
| [![Before · Reviewing optional cleanup](19-cleanup-21.png)](19-cleanup-21.png) | [![After · Reviewing optional cleanup](19-cleanup-22.png)](19-cleanup-22.png) |

### Two scans with different outcomes

The first two scans now have distinct labels. The first still has three unchecked items, while the second has only the isolated file.

| 1.14.0 (21) | 1.15.0 (22) |
| --- | --- |
| [![Before · Two scans with different outcomes](21-history-21.png)](21-history-21.png) | [![After · Two scans with different outcomes](21-history-22.png)](21-history-22.png) |

## Additional cases in build 22

- [After choosing Review flagged file](09-focused-22.png) — The file name, instructions, Quarantine, Show in Finder and Move to Trash fit in the compact window. The shortcut itself makes no file changes.
- [Repeated check in a small window](23-repeat-compact-22.png) — The quiet link to the unreadable settings remains visible at 610 × 426.
- [A report with no version](25-wildcard-22.png) — A name-only report explicitly says it has no version. Verify the publisher and release before use.
- [Two separate next steps](28-two-22.png) — Review the flagged file first. There is a separate button for the three items the scan missed.

## What to verify in staging

1. Run `./build-mac.sh` and `./tests/check-window.sh` in a disposable macOS account. The native smoke test exercises the app bridge, navigation to the correct file in a long result list, repeat AI review, name-only warnings and existing file protections. See [release qualification](../release-qualification.md) for the live workflow.
2. With a synthetic mixed report, choose **Review skipped items**. Check that the relevant group expands, focus moves there and no file changes. Restore a test file in an isolated account. It should need review again. Old reports should still open.
3. Review a test connection with unreadable settings twice. Use **See why** to reach the file. Verify that **Show in Finder** and **Recheck installed tools** are distinct from checking a link.
4. Compare a document with a pinned package against one with a name-only report. Confirm that the package details are absent from saved AI history. Disconnect the test account from the network and confirm that incomplete updates remain visible.
5. In Cleanup, check a single test cache file, compare the selection size with the group total and cancel the native confirmation. Nothing should be removed.

The images are a layout review. They do not establish usability with first-time users, battery life, detection rates or readiness for public distribution.
