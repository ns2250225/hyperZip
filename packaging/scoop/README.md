# HyperZip — Scoop bucket manifest

This directory holds the [Scoop](https://scoop.sh) manifest for HyperZip.

## Layout

| File | Purpose |
|------|---------|
| `hyperzip.json` | Manifest published to a Scoop bucket (e.g. `ScoopInstaller/Main` or a HyperZip-owned bucket). |

## Publishing

Scoop manifests live inside a *bucket* repository (a Git repo of JSON files under
`bucket/`). To publish HyperZip:

1. Fork or create the bucket repository you want to own, e.g.
   `https://github.com/<your-account>/scoop-hyperzip`.
2. Copy `hyperzip.json` into that repository's `bucket/` folder.
3. Update the `version`, `url`, `hash` and `arm64` fields for the new release:
   - `version` — the release tag without the leading `v`.
   - `url` — the `HyperZip-win-x64.zip` asset of that release.
   - `hash` — the SHA-256 of that zip (`certutil -hashfile HyperZip-win-x64.zip SHA256`).
   - `arm64.url` / `arm64.hash` — the same for `HyperZip-win-arm64.zip`.
4. Commit and push. Users can then run:

   ```powershell
   scoop bucket add hyperzip https://github.com/<your-account>/scoop-hyperzip
   scoop install hyperzip
   ```

## Notes

- The portable archive contains `HyperZip.exe`, `hzip.exe`, `hyperzip_shell.dll`,
  `hyperzip-sfx-stub.exe` and `portable.flag`; `extract_dir` points at the folder
  the release workflow creates.
- Read-only drive mounting additionally requires WinFsp 2.x, which the manifest
  does not install (it needs a driver-level install, not a portable copy).
