# Octopus checkup transport and cryptography (static)

Sample: `IBAMobileBankSecuritySuite`, SHA-256 `26e5d28d5eb5b78999c468bf3a2d5ebf5ffe9c185c10e508dc65b8ec819570ad`, ARM64, IDA base `0x0`. This is a static path map. No network request, decrypted payload, device execution, or backend decision was observed.

## From service to request

The app's `SealContainer.initializeContainer(config:signedConfig:)` reaches `OctopusContainer.initialize(with:)` (`0xE7B9C`) through `0x1CDFE0`. `OctopusConfig` has fields named `hostUrl`, `encryptionKey`, `sslCertificateSPKIHashes`, and `skipRequestEncryption`; this bank build supplies a config rather than relying solely on the default initializer's `localhost` value. The code also has a pilot-selection branch that can select `NotSelectedForPilotOctopusService` instead of `RealOctopusService`.

`RealOctopusService` builds a `NetworkService` (`0xBECFC`). Its checkup path at `0xCFC2C` constructs a request for the relative path **`/device/checkup`** (`0xD011C`) and has a cached-result branch before dispatching. The generic `NetworkService` sender at `0x6D578` appends the request path to its URL, selects an HTTP method from the request object, encodes `DeviceCheckupRequestDTO` with `JSONEncoder` (`0x6D840`), and initially installs that data as `URLRequest.httpBody` (`0x6D870`). It later calls `URLSession.dataTaskWithRequest:completionHandler:` (`0x6E9A0`) and `resume` (`0x6E9C8`). The actual host and request method for this installed session were not observed at runtime.

A separate scan-result path is now linked end to end in the static image. `0xCF424` accepts an array of `CaseExecutionResult`, filters/deduplicates it through `0xD3684` and local status checks, and builds a request for **`/device/scanResults`** (`0xCFA30`). Its `NetworkService` sender `0x6794C` calls `JSONEncoder.encode` for `UploadScanResultRequestDTO` (`0x67C28`), sets an HTTP body, takes the same conditional encryption/signature route, then calls `URLSession.dataTaskWithRequest:completionHandler:` (`0x68D88`) and `resume` (`0x68DB0`). This proves that case results can be packaged for a network request. It does not prove which results passed the filters on a device or that a request reached the server.

## Request protection branches

At `0x6D9A4`, the sender reads `NetworkService.skipRequestEncryption`. The branch using plain `application/json` (`0x6DA30`) additionally requires two local checks (`0x3F7E8` and `0x3FB54`) to succeed. Otherwise the request uses the inline MIME string `application/oej`. This branch is evidence of a protocol-level encrypted representation; the exact effective flag and branch for a real checkup request are not established.

The sender adds `X-Octopus-Version: 26.1.1` (`0x6DA60`). It base64-encodes values for `X-Octopus-Key-ES` (`0x6DB70`) and `X-Octopus-Content-ES` (`0x6E064`). At `0x6DD84`, it calls `0xC9BD4`; its helper `0xC9D48` uses `SecKeyCreateEncryptedData` with **RSA PKCS#1 encryption** (`0xC9DEC`) for one token/header construction. This does **not** mean that the entire request body is encrypted with RSA. The sender's encrypted branch eventually replaces the HTTP body (`0x6E7BC`) and adds `Content-Size` (`0x6E79C`). The symmetric body transform in this long function has not yet been reduced to a proven mode/format. The scan-results specialization `0x6794C` has matching `JSONEncoder`, encryption flag, RSA helper, conditional signer, and final `dataTask` stages.

If the request object's signature-required byte at `+0x20` is set, the sender invokes `0x5B9B0` (`0x6E090`) and adds a base64 `X-Octopus-Signature` header (`0x6E2E4`). The signing routine includes the bundle identifier, HTTP method/path, millisecond timestamp and eight random bytes from `SecRandomCopyBytes` in its input construction, then reaches `0xCA0A4` and `SecKeyCreateSignature`. That helper has branches for ECDSA and RSA signatures with SHA-256/SHA-512; the selected algorithm and whether this flag is set for `/device/checkup` have not been independently established. Do not equate every JWS/JWE/AES symbol in this mixed framework with this request.

The sender also adds `X-Octopus-AC` (`0x73148`). The preceding inlined 64-round SHA-256-like routine formats a 32-byte result as 64 hex characters. Its exact input/key relationship has not yet been proven, so this report calls it a digest header rather than an HMAC or a verified signature.

## Response path

The completion block at `0x543E4` passes response data/status/error to `0x93350` through `0x9DC3C`. The response handler reads `X-Octopus-Response` and checks for value `1` (`0x93A04…0x93A50`). It also inspects `Content-Type`; when it contains `application/oej`, the examined path constructs an **AES-CBC** decryptor (`0x942E4…0x94360`) and decrypts before decoding `DeviceCheckupResponseDTO` with `JSONDecoder` (`0x93CD0`). A later callback at `0xD2B20` stores the result in service state. This is a client response-processing path, not proof of any particular response from the bank server. The scan-results response specialization still needs a comparable field-level audit.

The framework contains `PinnedCertificateEvaluator`/SPKI-hash configuration and SecTrust calls. A separate local TLS delegate self-test is described in [the protection report](detection-cases.md). The exact real-session pin-validation outcome is not established by this static review.

## Server-directed task support

`RealOctopusService` constructs `GlobalServerTaskHandler` through `0xECF54`. Its static handler list contains `SendLogServerTaskHandler`, `AttestIOSDeviceServerTaskHandler`, `ClientActionServerTaskHandler`, and `CrashAppTaskHandler`. The last handler's witness table points to `0xECDE0` (task type `10`) and `0x41E10`, which reaches Swift `_assertionFailure` with a `Fatal error` message. The image also contains `ClientAction` and `serverTaskList` data types, and the event registry has client-action handlers.

This establishes client support for server-task dispatch, including a fatal path. It does **not** show a server sending task 10, a particular response carrying it, or the app actually crashing. The exact response-to-handler dispatch and policy remain to be traced.

## Separate log and JOSE facilities

The same Mach-O also embeds `AbbLogVault` and `AbbJOSESwift`, so crypto imports must be assigned to callers. `EncryptedFilePublisher` at `0x27A70` constructs a log format labelled `AES/CTR/NoPadding` and calls `0x2F650`; its helper `0x2FC28` wraps data using `SecKeyCreateEncryptedData` with **RSA-OAEP-SHA256**. `EncryptedFileUploader` is a distinct log-upload component. These are log-file operations, not evidence that `/device/scanResults` uses AES-CTR or RSA-OAEP.

`AbbJOSESwift` includes JWE/JWS, AES-GCM, HMAC, RS256 and ES256 implementations; for example `0x231C7C` calls `CryptoKit.AES.GCM.seal`. Their presence in the image does not establish that the Octopus scan-results endpoint uses those modes. `AbbSealMFA` also has transaction-authorization signing paths separate from RASP scan reporting.

## What remains unproved

- The effective host, pilot policy, request method, encryption flag, and signing flag for a device session.
- The exact byte-level `application/oej` body format and the key/IV derivation for the request.
- Which individual `JailbreakDetectionResult` passes the scan-results filters on a device and exactly how its detail fields appear in `UploadScanResultRequestDTO`. The static array-to-request route is established; effective runtime values are not.
- Server validation of signatures, reported anomalies, returned tasks, or any app-level block.
