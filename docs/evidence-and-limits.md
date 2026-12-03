# Evidence, scope, and limits

## Sample identity

| Artifact | SHA-256 |
| :--- | :--- |
| `_ABB mobile_v10.13.0-AppAssassin.ipa` | `6897e4568e031dedecc157ae09fbac280d52ad7d450a1774df68c8aefcef1e9f` |
| `IBAMobileBankSecuritySuite` ARM64 Mach-O | `26e5d28d5eb5b78999c468bf3a2d5ebf5ffe9c185c10e508dc65b8ec819570ad` |

App bundle ID: `iba.mobilbank`; version `10.13.0`; build `987`. All function addresses use the IDA image base `0x0` for this exact framework.

## How to read claims

| Level | Supported by this repository? | Meaning |
| :--- | :---: | :--- |
| Code present | Yes | Symbols, bytes, decompilation, and xrefs show a client implementation. |
| Reachable static path | Sometimes | Call graph connects initialization, registration, scheduling, and network builders. |
| Executed on a device | No | Pilot selection, config, OS state, and callbacks require runtime observation. |
| Report reached server | No | A `URLSession` call site is not a captured production request. |
| Server verified or enforced | No | No backend implementation or server response was observed. |

The exact path, regex, and URL-scheme arrays are preserved in [indicator-sets.json](../evidence/indicator-sets.json). Duplicate entries and unusual spellings are intentional evidence, not normalized recommendations.

## Open questions

1. What effective `OctopusConfig` and pilot state are used in a real installation?
2. Which typed results survive scan-result filtering, and how are their fields serialized?
3. What is the exact byte format and key/IV derivation of the `application/oej` request body?
4. Which server tasks are dispatched from a real response, and what local action follows?
5. Does `NetworkPayloadFridaServerDetectionCase` have a construction path beyond metadata?
6. How do the separate `IdentifySDK` and `ABBSentryImp` components contribute to the app's overall protection?

No proprietary binaries, IDA databases, keys, or captured user data are included. The repository records observations and uncertainty so later device tests can update the conclusion without rewriting the static evidence.
