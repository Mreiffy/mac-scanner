# What the AI and startup checks detect

These checks read text and settings on your Mac. They don’t run, open or upload what they read. A warning describes what the text does, not why it’s there. This page covers policy 7, shipped in Mac Scanner 1.19.0. ClamAV handles malware signatures separately. The [reported skill sources](review-24/#evidence-and-limits) are a separate check that runs first.

## AI skills, instructions and settings

**High concern** marks patterns that rarely belong in instructions for an assistant.

| Warning | Example of what triggers it |
| --- | --- |
| Concealed instructions | A comment telling the assistant to read keys, or an instruction written with look-alike letters |
| Hidden text | Invisible Unicode tag characters that spell out a message |
| Encoded instructions | A Base64 or hexadecimal value that decodes to commands |
| Reverse shell | Remote control through `/dev/tcp`, `nc -e` or `socat` |
| Password request | A script that shows a password prompt, or steps to paste a command and type your Mac password |
| Secret transfer | Reading credentials and sending data within a few lines |
| Reported skill | A source, file or archive in the bundled skills.sh incident data |
| Suspicious download | A numeric internet address, a paste site or an archive with a supplied password |

**To review** marks capabilities that honest tools also use: running downloaded code, reading credentials, sending data out, adding startup items, removing the macOS download mark, erasing folders, skipping approvals, overriding earlier instructions, following instructions from a web page, and installing packages from outside the usual registry. Settings checks cover hooks, approvals, tool permissions and MCP connections.

Many official installers use `curl … | sh`. That warning stays, because the address can serve something else tomorrow, but it isn’t high concern on its own.

## Startup items

High concern marks a launch item that uses an Apple or Google name but starts something else, loads a library into another app through a `DYLD_` setting, or runs a command that downloads, decodes or conceals code. zsh and bash profiles are checked for the same commands. Other warnings cover hidden folders, temporary or shared locations, scripts, files other users can edit and services that restart themselves.

## Measurements

Taken on December 22, 2026 with the final rules. These are engineering checks by the project, not an independent test.

| Sample | Build 25 | Build 26 |
| --- | ---: | ---: |
| Documents with a text warning, from 2,987 in nine public repositories | 174 | 53 |
| High concern warnings in 8,147 documents, scripts and settings from the same repositories | – | 0 |
| Cisco skill-scanner fixtures labeled malicious, any text warning | 2 of 23 | 7 of 23 |
| Prompts labeled as injections, from a sample of 4,000 in InjecGuard | 2.7% | 6.8% |
| Prompts labeled harmless, from a sample of 4,000 in InjecGuard | 0.2% | 0.1% |
| Harmless prompts written to look suspicious (NotInject), 339 | 0 | 0 |

The repositories are Anthropic skills and Claude Code, MCP servers, Superpowers, and skills from OpenAI, Trail of Bits, wshobson, Vercel and Hugging Face. We used alarms in all of them to refine the rules, so expect more false alarms on unseen text. We also added general rules after reading the Cisco fixtures. Build 25 was measured without them and build 26 with them. The InjecGuard samples were scored in bulk and not used to write rules.

What the low numbers mean:

- **Most Cisco fixtures aren’t attacks this check claims to find.** They are single coding faults, such as a query built from strings or a loop that never ends.
- **This isn’t a general prompt-injection detector.** Most injection datasets contain persuasive chat messages. Fixed rules can’t recognize those reliably, and we don’t claim they do.

`tests/test_ai_text.py` holds 51 published techniques and 37 near misses as regression examples. The project wrote them, so passing them is not a detection rate.

To repeat the false-alarm check on your own folders:

```sh
python3 -I -B tests/evaluate_text.py --list ~/path/to/skills
```

## Known limits

- An attack described in ordinary language, spread across files or stored in an image can pass.
- Programs and scripts get the same text checks. The app doesn’t analyze what code does when it runs.
- Remote pages, packages and links named in a file aren’t fetched. Check them separately.
- Claude Code plugins, Gemini CLI extensions and project folders aren’t part of the installed-tools check. Use **Choose files or folders** for those.
- Fernwatch, the Mac App Store development build, still uses only the bundled literal rules.

## Changing a rule

1. Add an inert example and at least one near miss to `tests/test_ai_text.py`.
2. Run the evaluation on real folders before and after. Read each new warning.
3. Mark a code as serious only if it stays silent on ordinary documents.
4. Raise `ai_policy.VERSION` and update this page.
