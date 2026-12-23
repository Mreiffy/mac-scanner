# Storage in Mac Scanner 1.20.0

Build 27 shows what uses the disk and what can go. The images were rendered in Chrome on Linux with sample data, not in the native app. Fonts and spacing differ slightly from macOS.

## Low space on Home

Home shows free space at all times. It asks for attention when free space falls below 10% of the disk or 50 GB, whichever is smaller. Security findings and missed checks come first.

[![Home with low space](home.webp)](home.webp)

## What uses the space

| Group | What it holds | Preselected | Can move to Trash here |
| --- | --- | --- | --- |
| Easy to clear | Downloads and build files from known tools, and packages in AI tasks unchanged for two weeks | Yes | Yes |
| Check before clearing | App caches of 1 GiB or more, installers older than two weeks, packages in recent AI tasks | No | Yes |
| Clear in another app | Docker, AI models, project copies, simulators, archives, backups, app data | No | No |
| Your files and apps | Main folders and Applications | No | Use the other reviews |

[![Storage](storage.webp)](storage.webp)

## After clearing

Folders move to the Trash after a native confirmation lists their paths. Each one is checked again first. The page then says that the space returns after emptying the Trash, and mentions Time Machine snapshots if there are any.

[![After clearing](cleared-compact.webp)](cleared-compact.webp)

## Limits

- Sizes are the blocks each folder uses. Files that share storage with a copy can free less than shown.
- Measurement stops after three minutes for one folder and ten minutes in total. The page lists what it could not measure.
- Packages may need an install command before a tool works again. A changed or untracked file inside a package folder goes to the Trash with it.
