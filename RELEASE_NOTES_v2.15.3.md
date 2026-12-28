# v2.15.3 — fix CI test failure from v2.15.2 (real Japanese names wrongly rejected)

## What happened

GitHub Actions caught a real bug: `testDebugUnitTest` failed on
`isPlausibleNameAcceptsOrdinaryAndSingleScriptNames`, specifically the
Japanese case `"日本サーバー"`.

## Root cause

`isPlausibleName()`'s script-mixing check (added in v2.15.2) treated any
name using more than one Unicode script as garbage. But ordinary Japanese
text routinely mixes kanji (Han), hiragana and katakana in a single real
word or name — `"日本サーバー"` ("Japan Server") is completely normal
Japanese, not script-mixed noise. The check would have rejected real
Japanese server names, which is exactly the kind of false rejection this
tool must not make.

## Fix

Han, Hiragana and Katakana are now treated as one group for this check
(they commonly co-occur in real Japanese text), while genuinely unrelated
scripts appearing together in one short token (e.g. Greek + Cyrillic, the
actual false positive this check targets) are still rejected.

## Verification — actually executed this time

No `kotlinc`/Gradle is available in this sandbox, so previous releases
this session could only be checked by brace/paren balancing and manual
tracing. This time, since the bug was caught by real CI execution, I ported
`isPlausibleName()`'s and `isPlausibleHost()`'s exact logic to a small Java
program (`java`/`javac` are available here) and ran all 12 test cases from
`ProfileUriEngineTest.kt` against it directly:

```
OK   Kenya Safaricom Unlimited
OK   US1
OK   Japanese mixed kanji+katakana
OK   blank
OK   Greek+Cyrillic 2-char
OK   control char
OK   host vpn.example.net
OK   host 203.0.113.5
OK   host 2001:db8::1
OK   host 999.1.1.1
OK   host blank
OK   host control char

Total: pass=12 fail=0
```

Plus the usual brace/paren balance check across all 30 `.kt` files:
`brace_diff=0, paren_diff=0`.

## Why this matters going forward

This is the first time this session a mistake was caught by your actual
build pipeline rather than by hand-tracing. It confirms the brace-balance
check was never a substitute for real compilation — it only proves the
file parses, not that the logic is correct. From here, any change to logic
like this (not just syntax) gets the same Java-ported dry run before
delivery when the logic is simple enough to port, since that's real
executed verification instead of a manual trace.
