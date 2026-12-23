# Automatic skill checks

[Issue #50](https://github.com/Mreiffy/mac-scanner/issues/50) · [Owner review #47](https://github.com/Mreiffy/mac-scanner/pull/47) · [Setup and troubleshooting](../support.md#automatic-skill-checks) · [Privacy](../privacy.md#automatic-skill-checks)

Mac Scanner 1.18.0 (25) adds two ways to check skills automatically. They work in the direct Mac app. The separate Store edition is unchanged.

| What you enable | What happens | When it stops |
| --- | --- | --- |
| **New downloads** and **Watch AI tools** | Review supported new or changed files directly inside Downloads after they settle. Keep the file closed until the virus scan and AI review finish. | Turn either switch off or quit Mac Scanner. Closing just the window leaves enabled watches running. |
| **Automatic skill checks** for a local assistant | The assistant calls the helper before a supported action. Mac Scanner checks the source or explains why it cannot. It pauses the request. | Choose **Turn off…** for that assistant and restart it. A disabled or untrusted hook cannot send checks. |
| **Assistant instructions** alone | Install the existing optional preflight skill. It can request a checked copy when invoked. | The assistant decides when to invoke it. This choice does not turn on the other two features. |

## Before and after

The pictures use synthetic events in an isolated, nonpersistent Mac WebKit view. They compare [1.17.0 (24)](https://github.com/Mreiffy/mac-scanner/commit/b4c5c536be28c6b48f6738a31cbfa48ba0a204c7) with the [new interface](https://github.com/Mreiffy/mac-scanner/commit/20ddaeb3a3e6c1d08a320863d4d25a88b356c6a1). Standard is 960 × 616 points and compact is 610 × 402. The native title bar, dialogs and version footer sit outside the captured area. Open an image to see it at full size.

| Task | Previous | Updated |
| --- | --- | --- |
| AI security, 960 pt | ![Previous AI security](before-start-960.png) | ![Updated AI security](after-start-960.png) |
| AI security, 610 pt | ![Previous AI security](before-start-610.png) | ![Updated AI security](after-start-610.png) |
| Watch AI tools, 960 pt | ![Previous Watch AI tools](before-settings-960.png) | ![Updated Watch AI tools](after-settings-960.png) |
| Watch AI tools, 610 pt | ![Previous Watch AI tools](before-settings-610.png) | ![Updated Watch AI tools](after-settings-610.png) |
| Assistant setup, 960 pt | ![Previous Assistant setup](before-connections-960.png) | ![Updated Assistant setup](after-connections-960.png) |
| Assistant setup, 610 pt | ![Previous Assistant setup](before-connections-610.png) | ![Updated Assistant setup](after-connections-610.png) |

The link checker, file picker, installed review, watch switch, review history, file actions and original instruction installer remain available. The separate connection panel explains which assistants have settings and lets you verify a request. The reviewed files list stays separate from installed AI tools and virus detections.

| After enabling | Standard | Compact |
| --- | --- | --- |
| Complete setup in the assistant | ![Complete setup in the assistant at 960 points](after-ready-960.png) | ![Complete setup in the assistant at 610 points](after-ready-610.png) |
| See the last response | ![See the last response at 960 points](after-test-960.png) | ![See the last response at 610 points](after-test-610.png) |
| Spot a new warning on Home | ![Spot a new warning on Home at 960 points](after-alert-960.png) | ![Spot a new warning on Home at 610 points](after-alert-610.png) |
| Review a file without opening it | ![Review a file without opening it at 960 points](after-download-960.png) | ![Review a file without opening it at 610 points](after-download-610.png) |

## What the checks cover

**Downloads.** The app reuses settled file events from the current watch. It checks Markdown (`.md` and `.markdown`), `.skill` packages, `skills-lock.json` and ZIP files up to 2 MiB that contain a skill or a known indicator. An explicitly named skill ZIP over that limit can produce an incomplete result. A normal small ZIP without a skill manifest or known match does not create an AI warning. The separate malware scan still applies.

The review uses bundled rules, local policy and available cached reports, with the app’s existing update schedule. A missing or stale report feed cannot produce a complete AI check. Up to 16 files run per batch, with 256 waiting and up to 64 recent warning rows retained in memory. An overflow is shown as incomplete. A later ordinary file cannot dismiss a warning for a different file. Use **Choose files or folders…** to check pre-existing files, subfolders or another location. This monitor cannot stop a file opening before it settles.

**Assistant connections.** The direct app must be installed as Mac Scanner in Applications. Setup asks the user to add one fixed, quoted command to the standard user profile for [Claude Code](https://code.claude.com/docs/en/hooks) or [Codex](https://developers.openai.com/codex/hooks). The assistant decides whether to trust and deliver `PreToolUse` events. The app never changes its trust policy. An edited entry, unexpected file, unsafe permissions or a change during approval stops the settings edit. Removing the connection leaves other settings and instructions in place. Do this before moving the app.

- Supported inputs are proposed `Bash` actions and Claude Code `WebFetch` requests. The helper recognizes common literal `skills add` forms, including an owner/repository plus one named skill, supported skills.sh listings, and certain direct GitHub folder or Markdown requests. It also checks recognized transfers for locally reported sources. SSH and GitHub CLI clone targets are compared locally.
- Unrelated commands continue without an approval from Mac Scanner. A simple unrelated shell command does not start Python or use the network. A test request records only the time and result.
- For a supported public source, the helper checks known sources, refreshes the normal protection sources as needed and inspects a staged copy. It never runs the proposed command. A recognized bulk install, uncertain source or incomplete check stays paused. The helper sends no allow decision. The assistant receives a fixed explanation. A different download could have changed, so even a clean copy cannot authorize the original action.
- Hooks do not cover unconnected tools, every command syntax, Terminal, browsers, remote sessions, custom profiles, untrusted callbacks or hosts that ignore failures or timeouts. A saved setting and an old receipt cannot guarantee future coverage. Check your host after upgrades.

## Repeatable checks

- [Downloads and assistant UI](../../tests/overview.js) covers permission states, cancellation, receipt display, focus, disconnection and incomplete downloads. [Native checks](../../tests/WebKitSmoke.swift) exercise a file arrival through the real bridge and verify queue and result handling.
- [Disposable profiles](../../tests/test_assistant_checks.py) exercise settings preservation, changed files, existing hooks, local reports, unsupported requests, privacy and opt-out. [Packaged checks](../../tests/check_assistant_hook.py) feed inert assistant events to the built helper without starting an assistant.
- [Live qualification](../../tests/live_scan.py) uses a pinned harmless public folder and standard antivirus test controls on isolated Mac runners. It does not fetch reported campaign content. Complete the [signed release and host checks](../release-qualification.md) separately.
