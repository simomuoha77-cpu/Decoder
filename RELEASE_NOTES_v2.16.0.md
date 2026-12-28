# v2.16.0 — Archive Browser (MT Manager-style file explorer)

## Why

The static server/config scanner has hit a real, hard limit on apps like
REG Tunnel VPN and TCx Tunnel Plus: their actual server data is encrypted
and only exists at runtime, not as plaintext in the installed APK. No
amount of better string/JSON parsing recovers data that genuinely isn't
there in readable form — that's not a bug to fix, it's what "static
analysis" means.

What *is* a real gap: you've had no way to look inside the APK yourself —
browse into `assets/`, `lib/`, split packages, pull out a file and inspect
it by hand, the way MT Manager does. This release closes that gap.

## What's new

**`ArchiveBrowserActivity`** — a real file-tree browser for any
APK/ZIP/JAR/AAR, reachable from two new buttons on the main screen:

- **BROWSE ARCHIVE** — pick any file; it's opened and browsed as an
  archive.
- **BROWSE INSTALLED APP** — pick an installed app. If it was installed as
  a split package (base + config splits), every installed split is listed
  and browsable — **this is the fix for the exact problem reported with
  REG Tunnel VPN**: its `base.apk` alone has no `lib/` directory, but a
  native library can live in a different installed split. Previously there
  was no way to see that split's contents at all; now you can open it
  directly, by its real installed path, and browse into its `lib/` folder
  if it has one.

Inside the browser:
- Full directory tree, including directories like `lib/` or `assets/`
  that have **no explicit zip entry of their own** — these are synthesized
  from the real file paths underneath them, the same way a real file
  manager does it, so a directory is never invisible just because of how
  the zip happened to be written. (`ArchiveTreeTest` specifically
  reproduces this exact case.)
- Tap a file for: **VIEW AS TEXT**, **VIEW AS HEX** (16-bytes-per-row dump
  with offset + ASCII column), **EXTRACT TO DEVICE STORAGE** (via Android's
  normal save dialog), and — for anything with an archive-like extension
  (`.zip`/`.jar`/`.apk`/`.apks`/`.xapk`/`.aar`) — **OPEN AS ARCHIVE**, which
  drills into a nested archive the same way, recursively. This is how a
  `.apks`/`.xapk` bundle's inner split APKs get browsed.
- Safety limits throughout: text/hex previews are capped (2MB / 64KB) with
  a clear "truncated" notice rather than silently cutting off; opening a
  nested archive entry is capped at 200MB and verified as a real,
  readable zip before a new browser screen opens on it, so a misnamed or
  corrupt file fails with a message instead of a crash.
- Never installs, runs, or modifies anything it opens — read-only, same as
  every other part of this tool.

## What this does NOT do (yet)

This is Phase 1 of the much larger "MT Manager + full discovery engine"
spec. Still not built: binary AndroidManifest.xml decoding, a dedicated
native-library/ELF explorer UI (the engine exists, `NativeElfEngine`, but
it's not wired to a browsable screen), full key/secret/certificate
scanning, and the dedicated per-category results UI. Those are separate,
large pieces of work and will come as their own releases, not bundled into
one unverifiable drop — see the "no fake success, no placeholder screens"
section of your own spec, which is exactly why this is being built this way.

## Tests and verification

- `ArchiveTreeTest.kt` — 10 tests covering the pure tree-building logic
  (directory synthesis including the lib/-with-no-explicit-entry case,
  sort order, trailing-slash equivalence, size lookups, archive-extension
  detection, size formatting).
- Before writing the Activity UI on top of it, `ArchiveTree`'s exact logic
  was ported to a small Java program (`java`/`javac` are available in this
  sandbox even without `kotlinc`) and all 17 cases were executed for real
  and passed — not just hand-traced. This follows directly from the
  v2.15.2/v2.15.3 lesson: a brace-balance check proves a file parses, not
  that the logic is right, so logic worth doubting gets an actual run
  wherever it can be ported.
- The Activity/UI code itself (`ArchiveBrowserActivity.kt`,
  `MainActivity.kt`'s new wiring) still cannot be compiled or run in this
  sandbox — no Android SDK/Gradle/Kotlin compiler here, as in every
  release this session. It was written carefully against the existing
  codebase's own established patterns (the cache-temp-file copy pattern
  from `Analyzer.kt`, the `ACTION_OPEN_DOCUMENT`/`ACTION_CREATE_DOCUMENT`
  flow already used in `MainActivity.kt`, the plain-View UI style with no
  RecyclerView/AppCompat dependency, matching this project's existing
  `minSdk 23` target with no new dependencies added) and re-read end to end
  for type correctness. One risky pattern (a non-local `return` inside an
  inline `.use {}` lambda) was deliberately rewritten to a plainer,
  unambiguous form rather than relying on a Kotlin idiom I could not
  verify compiles here.
- Full brace/paren balance check across all 33 `.kt` files (22 main + 11
  test): `brace_diff=0, paren_diff=0`.

This is new UI code with real device interaction (file pickers, dialogs),
so please test it first and report back exactly what breaks — that's a
much faster way to find the first real bug than me guessing blind.
