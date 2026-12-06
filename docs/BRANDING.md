# Branding and compatibility

## Two layers
**A. Display branding (mutable)** — `brand/brand.json`: `displayName`, `shortName`, `description`, `publisher`, `website`, `supportUrl`, `copyright`, `colors`, `wordmark`, `icons`.
Applied deterministically by `npm run brand:apply` to: `tauri.conf.json` (`productName` → window title, NSIS/MSI display name, install folder, Start-menu shortcut, uninstall entry, exe version resources; `bundle.publisher/copyright/shortDescription/longDescription/homepage`), `index.html` `<title>`, `Cargo.toml` description/authors, and `src/brand.generated.ts` (sidebar wordmark, About). Nothing relies on runtime JavaScript to rename Windows metadata.

**B. Stable identity (do not change)** — `brand/brand.json` → `identity`:
| Key | Value | Used for |
|---|---|---|
| `bundleIdentifier` | `com.serverpilot.studio` | Tauri identifier, WebView2 data, installer registry identity |
| `dataDirName` | `ServerPilotStudio` | `%LOCALAPPDATA%\ServerPilotStudio` (profiles, settings, known hosts, audit, metrics, logs) |
| `credentialService` | `ServerPilot Studio` | Windows Credential Manager namespace (`<profileId>:<kind>.ServerPilot Studio`) |
| `binaryName` | `serverpilot-studio` | Cargo package / exe name |

`brand.mjs` refuses (exit 2) any brand file whose identity differs; `validate-release.mjs` checks the identity against the constants compiled into the backend (`credentials::SERVICE`, the data-dir constant in `storage.rs`, the Cargo package name). Profile ids, settings and the audit log are independent of the display name.

## How to rebrand
1. Copy `brand/brand.json` → edit only the display fields (keep `identity`).
2. Replace icons in `src-tauri/icons` (`npx tauri icon <source.png>` regenerates all sizes).
3. `npm run brand:apply && npm run release:validate`, then `scripts\tauri-build.cmd`.
4. Run `node tests\e2e\brand-check.mjs <exe> brand\brand.json` and the install test from RELEASE.md.
A new display name installs into a new program folder (`%LOCALAPPDATA%\<new name>`) with a new Start-menu entry; uninstall the old-named program afterwards. Existing profiles and credentials remain accessible because the identity is unchanged.

## Verified (disposable build "Orbit Console QA", 2026-11-15)
`BRAND_FILE=brand/test-alt.json scripts\tauri-build.cmd` → installed: window title, exe ProductName/FileDescription/Copyright, Start-menu shortcut, uninstall DisplayName/Publisher/Version all showed the alternate brand; sidebar wordmark and About showed it; reading the real data folder, the renamed build listed the existing profile and found its credential in Credential Manager; real profile files were byte-identical; the real install was untouched; the alternate build was uninstalled and its bundles deleted.

## Changing the internal identity (not supported without review)
Changing any `identity` value orphans data. If ever required, implement a separately reviewed migration: (1) back up `%LOCALAPPDATA%\ServerPilotStudio` and export the credential list (names only); (2) copy data to the new folder; (3) re-create each Credential Manager entry under the new service name by reading the old entry in the backend, verifying, then (optionally) deleting the old one; (4) keep a rollback path that restores the backup and leaves old entries in place until the user confirms; (5) add compatibility tests for both directions before release.
