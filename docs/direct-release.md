# Direct Mac release checklist for the owner

[Installer readiness #40](https://github.com/Mreiffy/mac-scanner/issues/40) · [Qualification](release-qualification.md) · [Download guide](download.md)

[Verification code and tests](https://github.com/Mreiffy/mac-scanner/commit/6f2f98286513870b5870768738c20a6bf00a9f89) · [Setup and Advanced mode #41](https://github.com/Mreiffy/mac-scanner/pull/41)

Only the owner approves the production merge, signing, tag and publication. This checklist covers the direct Mac app. The Store build has a [separate process](app-store.md). None of the commands below creates a tag or a GitHub release.

## Prepare the two images

1. Start with the same reviewed source revision on both Mac architectures. Check that the version and build in `Info.plist` are newer than the public version. Complete both Mac build and standalone detection jobs. Verify the [runtime sources](../packaging/Runtime-sources.txt) and license obligations. Collect the corresponding upstream source archives and licenses for distribution.
2. Use a valid **Developer ID Application** identity and a **notarytool** profile in the owner’s keychain. Set `DEVELOPER_ID_APPLICATION` to the identity name and `NOTARY_PROFILE` to the profile name on the signing Mac. Keep credentials, profiles and certificates out of Git.
3. Run `packaging/standalone.sh --release` on each architecture. An Apple silicon Mac can also build the Intel app with `SCANNER_ARCH=x86_64 packaging/standalone.sh --release`. It can’t test that app without Rosetta, so the build says **NOT TESTED**. In that case, require a passing **Standalone detection and recovery** run on the same commit, which tests a cross-built app on an Intel Mac, and check the signed image on an Intel Mac before publishing. The release build runs local and live qualification, uses the hardened runtime and sends the signed app and disk image to Apple for notarization. It staples and assesses both. A `--local` build is for local testing only.
4. Collect both final images in a private, clean `build/` directory in the reviewed checkout on one Mac. The expected names are `Mac-Scanner-<version>-arm64.dmg` and `Mac-Scanner-<version>-x86_64.dmg`. Set `APPLE_TEAM_ID` to the expected ten-character team from the owner’s Apple developer account. Use an independent source for this value.

```sh
/usr/bin/python3 -I -B packaging/prepare_downloads.py --team "$APPLE_TEAM_ID"
```

The verifier checks sizes, SHA-256 hashes, Developer ID and team requirements, notarization, stapled tickets and Gatekeeper. It mounts each trusted image read-only without launching it. It checks the application link, product identity, version, build, OS requirement, executable architectures, bundled workers, interface, privacy document and launch agent. The binary code still needs normal source and build review. If any check fails, stop and correct the build. Do not use links from an earlier attempt.

## Review and publish manually

- Inspect `build/review-v<version>/RELEASE.md` and `SHA256SUMS`. The directory must be new. These are local review files. The links target the exact version and become usable only after owner publication.
- Test installation as a standard user on clean Apple silicon and Intel Macs with Gatekeeper on. Try accepting and refusing each permission, relaunching after login, receiving and opening an alert with the window closed, sleep and wake, a daily scan and safe quarantine recovery. Exercise verified upgrades and rollback against a previous signed release. Follow the remaining qualification gates.
- The owner decides whether to create the matching `v<version>` stable release. Include the generated notes, both disk images, checksums, required sources and licenses. Keep the exact names and bytes. Withdraw the release if a verification check fails.
- After publication, fetch the public metadata and compare the final assets with the same verified local pair. Save the output with the release evidence. If verification fails, withhold distribution and investigate before directing customers to the release.

```sh
gh api repos/Mreiffy/mac-scanner/releases/latest > build/latest-release.json
/usr/bin/python3 -I -B packaging/prepare_downloads.py --team "$APPLE_TEAM_ID" --check-upload build/latest-release.json
```

This compares the stable tag, upload state, canonical URLs, sizes and GitHub SHA-256 digests. It cannot confirm the launch or permissions experience. Download each public image and repeat the Gatekeeper and installation checks from a separate account.
