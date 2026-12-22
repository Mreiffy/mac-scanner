# Mac Scanner build 19 review

[Review the changes in #13](https://github.com/Mreiffy/mac-scanner/pull/13) · [Qualification and limitations](../release-qualification.md) · [Privacy](../privacy.md)

The direct app comparisons use the bundled interfaces from [build 18](https://github.com/Mreiffy/mac-scanner/tree/77af6d4e5bc475839478fb146f35b618bf70dd57) and [build 19](https://github.com/Mreiffy/mac-scanner/tree/186b26f). The examples use temporary settings and a harmless package. The browser harness supplies example native responses. It omits the app window frame, native version label and menu bar. The Mac build tests exercise the actual native bridge.

## A second connection in the same file

Calendar was already configured. Adding Notes left the same file flagged in build 18. Build 19 calls out one new connection. **Show name** verifies the source file again before displaying Notes in a native dialog. **Review details** focuses the changed entry. Disable unfamiliar connections in the host app and restart it. The two connections share a file, so the app does not offer to move the whole file.

| Build 18 | Build 19 |
| --- | --- |
| ![One file needs review](connection-18.webp) | ![One new connection with two next steps](connection-19.webp) |

## A helper inside a skill package

The same [two test files](../../tests/fixtures/review-skill/) were reviewed by each version. Build 19 identifies the affected helper and the source. The publisher remains unknown. Verification details and the option to check the whole package are still available.

| Build 18 | Build 19 |
| --- | --- |
| ![Combined warning and file count](package-18.webp) | ![The warning belongs to example.md and the entry file has no matching rule](package-19.webp) |

## Monitoring and history

The settings keep new downloads, daily checks and engine retention. **Open at login** is optional. Closing the window keeps enabled watches running in the menu bar. Quitting stops them. A file can open before inspection finishes.

| Build 18 | Build 19 |
| --- | --- |
| ![Previous scan settings](settings-18.webp) | ![Scan settings with login control and background guidance](settings-19.webp) |
| **Build 19 · On-device AI history** | **Build 19 · Definition and app status** |
| ![Two distinct checks and a clear history control](history-19.webp) | ![Manual app updates and date of the definition check](definitions-19.webp) |

## Compact windows

The app retains the navigation menu, manual review and file selection. An eligible installed skill can be quarantined from its expanded details after confirmation. An unreadable configuration prevents saving a comparison. The narrower example is a web layout stress check. Both products target macOS.

| Build 18 | Build 19 |
| --- | --- |
| ![Skill review at 610 pixels](skill-18.webp) | ![Changed instructions and a direct route to details at 610 pixels](skill-19.webp) |
| ![Unreadable settings at 390 pixels](coverage-18.webp) | ![Partial coverage explained at 390 pixels](coverage-19.webp) |

The browser checks exercised 33 example states at 320, 390, 610, 741, 960 and 1,280 pixels in the candidate and at 390, 610 and 960 pixels in the earlier build. All 297 layouts fit without horizontal overflow in the tested containers. Separate interactions exercised name review, warning retention, clear history, cancellation, quarantine, restore, empty and denied states, login status, package detail, pause and resume. These checks complement the bundled WebKit tests.

## Fernwatch development edition

These are native SwiftUI captures with an example local entitlement. Earlier builds watched only for new files. The new build watches AI changes in a folder selected by the user. The New files controls remain below the AI review. Select folders again after relaunch. The entitlement and folders in these examples were supplied for testing. No purchase was made.

| Build 1 | Build 2 |
| --- | --- |
| ![New files watch at 970 points](fernwatch-1-970.webp) | ![AI folder watch and changed connection at 970 points](fernwatch-2-970.webp) |
| ![Compact file watch](fernwatch-1-760.webp) | ![Compact AI folder watch](fernwatch-2-760.webp) |
