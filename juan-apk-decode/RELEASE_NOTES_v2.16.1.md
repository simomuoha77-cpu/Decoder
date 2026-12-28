# JUAN APK DECODE v2.16.1

## What changed

Added a new, deliberately separate recovery category: **named network/carrier picker
entries** — the kind of list shown in REG Tunnel VPN's own in-app "choose a network"
screen (e.g. "kenya AIRTEL Free Net 🇰🇪", "South Africa Vodacom free✅ 🇿🇦",
"GhanaMTN Free 2️⃣0️⃣2️⃣6️⃣").

This is a direct response to the screenshot you sent of that picker screen and the ask to
"think as Master... it should list them." Here's exactly what this does and does not mean:

### What it IS
A scan now walks every readable JSON fragment in the APK (same places `Servers`/`Tweaks`
are found) looking for objects that have **both** a `Name` field and a `Flag` field — no
other fields required. When both are present, it's recorded as a `RecoveredNetworkLabel`:
just a name and (if present) the flag value, plus which file it came from.

### What it is NOT
It is **not** a VPN server profile. A network label has no host, no port, no protocol —
nothing to connect to. It is never merged into `Servers` or `Tweaks`, and it is never
treated as, or reported as, a confirmed or partial server. If the app's actual network
picker data (hostnames behind each named entry) is encrypted or only assembled at runtime
by native code, this feature will show you the **names** without ever claiming a server
address was recovered — because none was.

### Where it shows up
- **On-screen report**: new section `NETWORK / CARRIER PROFILE NAMES FOUND (N)`, placed
  right after `RECOVERED TWEAKS` and before `CONFIGURATION REFERENCES`. Explicitly labeled:
  "no server address was recovered for these — they are NOT connectable VPN server
  profiles."
- **JSON export**: new top-level key `"NetworkLabels"` (array of `{name, flag, sourceEntry}`),
  completely separate from `"Servers"` and `"Tweaks"`. Also added `networkLabelCount` to the
  export's metadata block.

### Why this might still show 0 on REG Tunnel VPN
If REG Tunnel VPN's network list is itself encrypted at rest (same as its server list) or is
only constructed in memory by native code at runtime, a static scan still won't find plain
`Name`/`Flag` JSON for it — same honest limitation as before, just now covering this new
data shape too. If that's what you see, it tells us something useful: that list isn't sitting
as plain JSON in the APK either.

### One thing I need from you, since I don't have the APK file myself
Use the **BROWSE ARCHIVE** / **BROWSE INSTALLED APP** feature from v2.16.0 to open REG
Tunnel VPN and manually **VIEW AS TEXT** these files:
- `assets/custom1.json`
- `assets/custom2.json`
- `assets/v2inject.json`
- `assets/v2ray_config.json`
- `assets/configfile.json`

Tell me what's actually inside (readable JSON? binary garbage? empty?). That's the fastest
way to know whether the network list is reachable by static analysis at all, or whether it's
genuinely locked behind encryption/native code — in which case no amount of JSON-shape
scanning will ever surface it, and that needs to be said plainly rather than faked.

## Testing

- New `NetworkLabelFinderTest.kt` (6 tests): extraction of valid Name+Flag entries, rejection
  of objects missing either key, confirmation the data class has no host/port field at all
  (structural guarantee against fabricating server data), blank-name rejection, nested-object
  traversal, and deduplication.
- Logic also independently re-verified by porting `NetworkLabelFinder.walk` to a standalone
  Java program (`VerifyNetworkLabel.java`, plain `Map`/`List` in place of `org.json`, since no
  compiler is available in my sandbox for the real Kotlin/Android code) and running it for
  real: **14/14 checks passed**, including the `MAX_LABELS` cap and case-insensitive key
  matching.
- Brace/paren balance check re-run across all 34 `.kt` files in `main` + `test`: all OK.
- `ReportFormatter.kt` and `JsonExporter.kt` changes reviewed by hand against the existing
  `Tweaks` section they're modeled on — no change to any existing field, key, or section.

## Verification limits (same as every release this session)

I have no Android SDK/Gradle/Kotlin compiler in this sandbox, so the real build and test
suite only run in your GitHub Actions CI. As always, the actual proof is `gh run watch` after
you push.
