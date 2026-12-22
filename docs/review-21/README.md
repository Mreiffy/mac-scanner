# Mac Scanner 1.14.0 · build 21

This review covers the direct Mac app. [Background work #32](https://github.com/Mreiffy/mac-scanner/issues/32) and [installed AI checks #33](https://github.com/Mreiffy/mac-scanner/issues/33) are independent of the sandboxed Fernwatch edition.

## What changed while idle

Build 20 started a content review at each watch interval. [The new watch](https://github.com/Mreiffy/mac-scanner/pull/34) compares native file and directory metadata at the same interval. When nothing has changed, it leaves the existing result and review date alone. It discards the snapshot when the watch stops. A changed item or feed, uncertainty about file access, a manual check, launch and wake trigger content checks. A full review is also due after 30 minutes. A busy or sleeping Mac can delay work.

Disabled AI and startup watches need no minute timer. App and definition updates have their own deadlines. Closing a monitored window pauses visual updates. New downloads still use file events, a settling check and a 20-second reconciliation. Quitting stops the watches.

### CPU measurement

These are median CPU times from three runs on Apple silicon. Each pass used a disposable Codex skill directory with 700 Markdown files containing eight copies of the same 48-byte line. The text rules were bundled, with no cached package reports. The Python measurement covers the review call inside a fresh process. The native measurement covers the comparison loop with a previously captured snapshot. It excludes UI, launch costs and other watches.

| Operation | CPU time |
| --- | ---: |
| Build 20, one content review | 0.0482 seconds |
| Build 21, one content review including metadata capture | 0.0492 seconds |
| Build 21, 60 comparisons of an unchanged snapshot | 0.1098 seconds total |

The benefit comes from skipping redundant content reads. The 60 comparisons ran back to back on the same snapshot. An actual hour includes scheduled rereads and any work triggered by changes. Battery runtime also depends on the Mac, enabled watches, installed tools, network activity and other apps.

To exercise the native comparison on macOS, run `python3 -B -m unittest discover -s tests -p 'test_review_watch.py'` from the repository root. The [native probe](../../tests/ReviewProbe.swift) checks the expiry and clock rollback paths and times the comparison loop. The tests cover edits with unchanged modification times, permission changes, folder moves, links, new locations and feed changes. The [window test](../../tests/WebKitSmoke.swift) checks that an unchanged interval skips the worker and that a subsequent edit reaches the interface.

## Reading AI security results

The images use the real interface with synthetic files and sample reports. They show browser-rendered previews of the Mac app at desktop and narrow widths. No personal settings, paths or scan history are included.

| Build 20 | Build 21 |
| --- | --- |
| ![Generic warning for linked skills and supporting files](coverage-20.webp) | ![Reviewed text and supporting items have separate counts](coverage-21.webp) |
| ![Previous result on a narrow screen](compact-20.webp) | ![New narrow result retains both check buttons and the watch](compact-21.webp) |

The same sample includes six shared skills, a TypeScript project configuration with comments and trailing commas, a linked helper folder, an image and an empty setup marker. The verified Markdown and project configuration now contribute to the checked count. The last three items stay outside the text review. Separate file scans remain available for original files and folders.

| Linked instructions | First unreadable configuration |
| --- | --- |
| ![Read-only shared skill with its source guidance](linked-21.webp) | ![A specific settings file needs another check](gap-21.webp) |

| Repeated issue after choosing See why | Reported package |
| --- | --- |
| ![The reason stays visible under Incomplete](repeat-21.webp) | ![A reported match retains the priority position](critical-21.webp) |

The new filters retain **All details**, **Show more** and **Show in Finder**. Items can belong to multiple groups. A helper file can be outside text review and still require review for code. **Check this Mac**, **Choose files or folders**, the watch, history, comparison, verified connection names, eligible quarantine actions and online checks remain available under their original conditions. Shared files never gain quarantine or connection-name actions. Saving a comparison and confirming removals still require complete coverage.

### Verification

- Run `python3 -B -m unittest discover -s tests`. The [shared skill tests](../../tests/test_shared_skills.py) cover changed destinations, links outside the allowed scope, ownership and mode checks, hard links, missing sources, limits, reported hashes, code warnings and private comparison records. Strict security settings still reject comments and trailing commas.
- Exercise the report with no tools installed, missing reports, review limits, a new connection, existing permissions and more than 20 rows. Select **Supporting** and then **Review details** on a priority item. Verify the intended row opens with keyboard focus.
- Repeat an incomplete check with watching enabled. The large coverage warning should give way to an inline explanation. **See why** should still open the affected item. A reported package keeps its warning.
- The sample interface passed 546 assertions across ten scenarios at widths of 320, 390, 610, 766, 1020 and 1220 pixels with reduced motion. No horizontal overflow or browser errors were observed. Native operations require the Mac build.
