# Endfield Android resource downloads

This repository contains download and verification tools with inventories for Android 1.7.2. Run the commands from the checkout root with Python 3.11 or later. The payloads are stored locally under the ignored `payload/` directory.

| Collection | Source | Local directory |
| --- | --- | --- |
| Global Android `1.7.2` v71 | Installed `com.gryphline.endfield.gp` over USB | `payload/android-1.7.2-v71/` |
| CN Android `1.7.2` v71 | Public Hypergryph launcher download | `payload/android-1.7.2-cn/` |

The Global collection separates the five installed APKs under `packages/`, the downloaded VFS tree and two indexes under `device-files/`, and APK-bundled VFS data under `bundled-vfs/`. The CN standalone APK and its bundled files have their own directory. The two channels have separate package identities and resource inventories.

The saved Global snapshot has 1,238 device-verified files totaling 34,988,358,026 bytes. This includes 1,231 VFS files (33,308,064,631 bytes), two VFS indexes, and five APKs. The CN APK adds 1,651,801,810 bytes. Extracted copies and generated indexes are excluded from these totals.

## Copy or verify the installed Global build

Use an authorized USB debugging connection and Android platform-tools. The importer checks the package and version before it copies the APKs, VFS tree, indexes, and any standard expansion files. It compares the local bytes against the phone's SHA-256 hashes and reuses verified files. The verification receipt goes under the payload's `metadata/` directory. The inventory covers files installed on the connected device. A device with different optional game downloads may produce a different inventory.

```powershell
py -3 tools/import_device.py --adb adb --root .
py -3 tools/import_device.py --adb adb --root . --verify-only
```

After a complete import or verification, generate the shareable inventory from the verified receipt. The command rechecks all listed files locally and writes only package metadata, relative paths, sizes and SHA-256 hashes.

```powershell
py -3 tools/import_device.py --root . --offline-inventory
py -3 tools/import_device.py --root . --verify-inventory
```

Use `--verify-inventory` on another workstation with the tracked manifest and a copy of `payload/`. It works offline without the original device receipt.

## Fetch the public CN build

```powershell
py -3 tools/fetch.py manifests/android-1.7.2-cn-public.json --root . --jobs 1
```

The public launcher URL redirects to the versioned APK. The manifest pins its size and SHA-256 so a later launcher update cannot silently replace the 1.7.2 package. Add `--verify-only` to check the existing copy offline. The parallel Global fetch manifest, `manifests/android-1.7.2-v71-public.json`, contains the production updater configuration. The configuration returned `{"use-assets": false}` and carried no resource list. The publisher distributes the Global app through [Google Play](https://play.google.com/store/apps/details?id=com.gryphline.endfield.gp).

## Extract or verify bundled resources

```powershell
py -3 tools/export_bundled_vfs.py payload/android-1.7.2-v71/packages/split_assetpack.apk --output payload/android-1.7.2-v71/bundled-vfs
py -3 tools/export_bundled_vfs.py payload/android-1.7.2-cn/packages/endfield-hg-1-1.7.2.apk --output payload/android-1.7.2-cn/bundled-vfs
```

The exporter copies the VFS blocks, chunks and root indexes from the supplied APK. It validates each ZIP CRC and records each resource's SHA-256. Add `--verify-only --inventory manifests/android-1.7.2-v71-bundled-vfs.json` to check the extracted Global files against the recorded inventory. For the CN extraction, use `manifests/android-1.7.2-cn-bundled-vfs.json`. On v71 the 82 bundled files matched across the two packages by SHA-256.

For client analysis, the Global native inventory identifies the APK members and checksums for `boot.config`, `global-metadata.dat` and ARM64 `libil2cpp.so` under `payload/android-1.7.2-v71/native/`. `manifests/android-1.7.2-v71-packages.json` records the five APKs pulled from the Global device.

## Supplemental VFS and installed ARM64 libraries

The [supplemental manifest](manifests/android-1.7.2-v71-installed-extras.json) records five Chinese audio and lip-sync chunks for VFS 29190603, totaling 1,811,195,096 bytes. Their live SHA-256 hashes and indexed VFS content MD5 values matched the staged files. Both root indexes and the two affected block descriptors matched the original 1,238-file snapshot. The chunks live under `installed-extras/device-files/VFS/` and can be added to a disposable VFS view for indexing. Ten Japanese and Korean audio and lip-sync chunks were still absent in this capture.

The same manifest records all 29 installed ARM64 libraries. The installed copies matched the size and SHA-256 of their exact signed APK members. The inventory reuses `native/libil2cpp.so`, and the shared Unity `global-metadata.dat` also matched the existing local copy. For a fresh extraction, open the listed `member` from its `apk` under `packages/` and save it at `path`. To recheck a device, verify package `com.gryphline.endfield.gp` at version `1.7.2` v71 first. Hash only the listed library basenames under the package manager's declared `legacyNativeLibraryDir/arm64` and the listed `vfs_path` entries under the package's shared `files/VFS/`.

Verify the staged files from the checkout root. The manifest stores MD5 in ordinary digest byte order. AnimeStudio JSONL emits `contentMd5` as a little-endian UInt128 in hex, so reverse the 16 bytes before comparing it with `vfs_content_md5`.

```powershell
$extras = Get-Content -Raw manifests/android-1.7.2-v71-installed-extras.json | ConvertFrom-Json
foreach ($entry in ($extras.supplemental_vfs.files + $extras.installed_arm64_native.files)) {
    $file = Get-Item -LiteralPath $entry.path -ErrorAction Stop
    if ($file.Length -ne $entry.bytes -or (Get-FileHash -LiteralPath $file.FullName).Hash -ne $entry.sha256) {
        throw "Size or SHA-256 mismatch on $($entry.path)"
    }
    if ($entry.vfs_content_md5 -and (Get-FileHash -LiteralPath $file.FullName -Algorithm MD5).Hash -ne $entry.vfs_content_md5) {
        throw "VFS content MD5 mismatch on $($entry.path)"
    }
}
```

The local receipts in `payload/android-1.7.2-v71/installed-extras/` are `device-extras-receipt.json`, `apk-static-members-receipt.json`, and `native-libraries.json`. The APK receipt includes the additional Unity and Android presentation resources, with identical bytes stored only once.

To verify and index the supplement directly, set `$cli` to the built AnimeStudio executable and use the original installed capture as the metadata fallback.

```powershell
$android = 'payload/android-1.7.2-v71'
& $cli vfs-index -s "$android/installed-extras/device-files" --fallback-assets "$android/device-files" -b audio-chinese -b json-lip-chinese --verify-md5 --jsonl -o "$android/metadata/chinese-vfs-index.jsonl"
```

## Search logical VFS files

Build AnimeStudio from its `main` branch and run its Endfield CLI from this checkout. Set `$cli` to the built executable.

```powershell
$android = 'payload/android-1.7.2-v71'
& $cli vfs-index -s "$android/device-files" --fallback-assets "$android/bundled-vfs" --jsonl -o "$android/metadata/vfs-index.jsonl"
& $cli vfs-index -s "$android/bundled-vfs" --allow-missing-chunks --jsonl -o "$android/metadata/bundled-vfs-index.jsonl"
rg -i 'FactoryBuildingItemTable' "$android/metadata/vfs-index.jsonl"
```

The baseline capture indexed 535,872 logical file references across 25 blocks. Its index records 15 deferred audio and lip-sync chunk references with `exists: false`. The five later Chinese chunks are inventoried separately above. Use `--verify-md5` with a block or filename filter to check the corresponding present payloads. [AnimeStudio Endfield CLI guide](https://github.com/Personal-Stuffs-johnmart19/endfield-animestudio/blob/main/docs/ENDFIELD.md)
