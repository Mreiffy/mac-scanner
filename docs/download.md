# Get Mac Scanner

You need **macOS 14.8 or later**. Mac Scanner for direct download includes its own scanner. You don’t need an account, a subscription or Terminal.

## 1. Find your version

Choose the **Apple menu → About This Mac** in the upper-left corner. Look for **Chip** or **Processor**.

| About This Mac shows | Choose this download |
| --- | --- |
| Chip — Apple M1, M2, M3, M4 or later | **Download for Apple silicon** |
| Processor — Intel | **Download for Intel** |

**[See official Mac Scanner releases](https://github.com/Mreiffy/mac-scanner/releases)**

Look for the latest stable release and choose the matching download in its description. If you see “There aren’t any releases here,” only source files, or no matching download, **please wait for the installer**. Source code, test builds and files from other sites aren’t the public Mac app.

## 2. Install the app

1. Open the downloaded disk image. Its name ends in `.dmg`.
2. Drag **Mac Scanner** onto **Applications** in the window that appears. Eject the disk image in Finder.
3. Open **Applications → Mac Scanner**. If macOS says it can’t verify the app, the file is damaged or a developer can’t be verified, stop. Leave the file closed and [get help](support.md). Keep your Mac’s security settings on.

## 3. Set up automatic checks

Choose **Set up checks** on Home. If some checks are on, choose **Review setup**. Review the settings. Leave notifications and the first scan selected if you want them, then choose **Turn on checks**.

![The setup window with notification and first scan choices](review-23/setup-610.png)

- Allow **Downloads** so the app can check new files there.
- Allow **Login Items** so the app can start when you sign in and run the 9 AM scan.
- Allow **Notifications** if you want warnings while the window is closed. Mac Scanner keeps file names out of notifications.

Return to Home to see whether each check is running. Follow the next step if an amber message appears. The first scan downloads virus definitions and may take a few minutes. You can change individual settings in **Manage checks**. **Advanced** opens the full scanner and its technical controls.

If you see **Allow Downloads access**, choose **Open Files & Folders**, allow the Downloads folder for Mac Scanner and return to Home. Run **Quick scan** to include files that arrived while access was off.

## Day to day

Once the shield appears in the menu bar, close the window and leave the app running. Quitting stops the watches until you open the app again. A daily scan can run separately while you’re signed in.

**Wait for a scan result before opening an unfamiliar download.** New files in Downloads are checked after they arrive. The app can’t stop a file from opening or detect every threat. If there’s a warning, keep the file closed and select **Review findings**. You can isolate a file in Quarantine and get help before deciding whether to delete it.

[Troubleshooting and permissions](support.md) · [Privacy](privacy.md)
