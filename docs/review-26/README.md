# Clearer AI and startup warnings in Mac Scanner 1.19.0

Build 26 compared with [build 25](../review-25/). Both reviewed the same synthetic files with the real review code. The images were rendered in Chrome on Linux, not in the native app, so fonts and spacing differ slightly from macOS. The names, addresses and files are fictional.

## Home and installed AI tools

A calendar skill contains a comment aimed at the assistant and a setup command that runs a download from a numeric address. Build 25 passes the comment, and Home shows no priority warning. Build 26 puts the file first, says why and gives the lines. It also covers Windsurf, Gemini CLI and GitHub Copilot settings.

| 1.18.0 (25) | 1.19.0 (26) |
| --- | --- |
| [![Before · Home](home-25.webp)](home-25.webp) | [![After · Home](home-26.webp)](home-26.webp) |
| [![Before · Installed AI tools](ai-details-25.webp)](ai-details-25.webp) | [![After · Installed AI tools](ai-details-26.webp)](ai-details-26.webp) |

## Before installing a skill

A setup guide asks for a password-protected archive and an encoded command.

| 1.18.0 (25) | 1.19.0 (26) |
| --- | --- |
| [![Before · Skill check](skill-25.webp)](skill-25.webp) | [![After · Skill check](skill-26.webp)](skill-26.webp) |

## Startup items

A launch agent uses an Apple-style name, and a shell profile runs downloaded code at every sign-in.

| 1.18.0 (25) | 1.19.0 (26) |
| --- | --- |
| [![Before · Startup items](startup-25.webp)](startup-25.webp) | [![After · Startup items](startup-26.webp)](startup-26.webp) |

See [what the checks detect](../detection.md) for measurements and limits.
