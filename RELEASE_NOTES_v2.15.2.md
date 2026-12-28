# v2.15.2 — close the remaining garbled-name noise

## What triggered this

Falcon re-scanned REG Tunnel VPN.apk on v2.15.1. The `"r."` false positive
was gone, but `"ϧЛ"` (classes.dex) was still reported as a PARTIAL profile.

## Why v2.15.1 didn't catch it

v2.15.1 only validated the **host** half of a share-link match. In this
case the coincidental match's host portion happened to decode into
something that is syntactically an ordinary-looking token (letters/digits
only — the same thing a chunk of base64 data looks like), so it passed the
host check. The garbage was entirely in the URI **fragment**, which is used
as the profile's `Name` and is percent-decoded as free-form UTF-8 — so a
match that was never a real link can still produce a plausible host next
to a nonsense name.

## Fix

Added `HostPlausibility.isPlausibleName()`: rejects a name that contains a
control character, or that mixes more than one non-trivial Unicode script
among its letters (e.g. Greek + Cyrillic in the same 2-character token).
A real saved server name — in English or any other language — is
consistently one script; short, cross-script jumbles are not names, they're
decode artifacts. Wired into `ProfileUriEngine.classify()` alongside the
existing host check.

This does **not** reject genuine non-English names (tested: Japanese,
mixed letters+digits like "US1", multi-word English names) — only the
narrow pattern actually observed in the false positive.

## Tests added

- `shortSchemeMatchWithPlausibleHostButGarbledFragmentIsStillRejected` —
  reproduces the exact shape of the real false positive (plausible host,
  garbled fragment/name) and asserts it's dropped.
- `isPlausibleNameAcceptsOrdinaryAndSingleScriptNames` — direct coverage of
  `isPlausibleName()`: accepts English, a single non-Latin script, and
  alphanumeric short names; rejects blank, control characters, and
  script-mixed garbage.

## Verification

No compiler available (as in every release this session). Full brace/paren
balance check across all 30 `.kt` files: `brace_diff=0, paren_diff=0`.
`isPlausibleName()`'s logic was traced by hand against each new test case,
including confirming `Character.UnicodeScript.of()` correctly classifies
digits/punctuation as COMMON (excluded from the script-mixing count) so
alphanumeric names like `"US1"` aren't penalized.

## Still unresolved from this scan (unchanged, not a bug)

`CONFIRMED PROFILES: 0` remains correct — REG Tunnel's real selected server
isn't recoverable from the installed APK's readable contents by design.
The single remaining PARTIAL entry (`"client"`, host `0.0.0.0` from
`res/raw/config.ovpn`) is the bundled default template, correctly flagged,
not noise.
