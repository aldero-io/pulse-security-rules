# Pulse security rules

The list of known Mac malware that [Pulse](https://trypulse.studio)'s Security Check uses to flag startup items. It's rebuilt daily from public sources, signed, and published here and at `https://trypulse.studio/security/rules.json`.

## Sources

- [Objective-See's Mac malware list](https://objective-see.org/malware.html): SHA-256 hashes of known Mac malware families.
- [MalwareBazaar](https://bazaar.abuse.ch) by abuse.ch: recent Mach-O malware samples, used under its free fair-use terms. Pulse is a free, non-commercial app.
- `additions.json`: entries we add ourselves.

Thanks to Objective-See and abuse.ch for publishing these lists.

## How Pulse uses it

1. Pulse downloads `rules.json` and `rules.json.sig` about once a day.
2. It checks the Ed25519 signature against the public key built into the app (`public-key.txt`). If the signature doesn't match, Pulse ignores the file and keeps the last good rules.
3. During a Security Check, it compares each startup item's file hash, launchd label and bundle ID with the rules. A match is shown as a known threat.

The rules are one signal. Pulse also flags startup items that are unsigned, not notarized, or missing their program, which catches threats no list knows about yet. It is not an antivirus.

## Format

```json
{
  "format": 1,
  "version": 202612011200,
  "generated": "2026-12-01T12:00:00Z",
  "sources": ["objective-see", "pulse"],
  "hashes": { "<sha256>": { "name": "...", "type": "...", "source": "..." } },
  "labels": ["<launchd Label>"],
  "bundleIds": ["<bundle id>"]
}
```

`rules.json.sig` is the base64 raw Ed25519 signature of the exact bytes of `rules.json`.

## Build

`python3 build.py` (standard library only) writes `rules.json` when the rules changed. It refuses to publish a file with fewer than 100 hashes, or with less than half of the previous file's. `sign.sh` signs it with the key in `$RULES_SIGNING_KEY`. The `Build rules` workflow runs both daily.

## Reporting

To suggest an addition or report a false positive, open an issue or email support@aldero.io.
