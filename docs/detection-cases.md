# ABB mobile 10.13.0 — static protection review

## Scope and sample

- IPA: `_ABB mobile_v10.13.0-AppAssassin.ipa`, SHA-256 `6897e4568e031dedecc157ae09fbac280d52ad7d450a1774df68c8aefcef1e9f`.
- Bundle: `iba.mobilbank`, version `10.13.0`, build `987`.
- Main reviewed image: `IBAMobileBankSecuritySuite`, ARM64 Mach-O, SHA-256 `26e5d28d5eb5b78999c468bf3a2d5ebf5ffe9c185c10e508dc65b8ec819570ad`, IDA base `0x0`. The app executable links this framework. Its Swift protection module is named `AbbOctopus`.
- Evidence: static Mach-O bytes, IDA MCP cross-references/decompilation, exact array bytes, and the IPA `Info.plist`. There is **no iOS runtime trace or server response** in this review. Addresses apply only to this image.

This report inventories the 20 cases explicitly constructed by the image's eight `Control` registries. **That registry is not the whole protection surface of this Mach-O.** Screen capture, VPN/proxy, call state, App Attest, server-directed tasks, and other security-related services are mapped separately in [OTHER_MECHANISMS.md](other-mechanisms.md). Other embedded IPA SDKs are another scope: `IdentifySDK` contains Cydia/MobileSubstrate and `jailBreakStatus` strings, and `ABBSentryImp` contains `isJailbroken`/Substrate strings; neither is classified as an active additional detector here from strings alone.

## Initialization and execution map

```mermaid
flowchart LR
  A[ABB mobile] --> B[IBAMobileBankSecuritySuite]
  B --> C[SealContainer.initializeContainer]
  C --> D[OctopusContainer.initialize]
  D --> E{pilot selection}
  E --> F[RealOctopusService]
  E --> G[NotSelectedForPilotOctopusService]
  F --> H[20 registered cases]
  H --> I[CaseExecutor and RecurringCaseExecutor]
  I --> J[typed result callback]
```

`SealContainer.initializeContainer(config:signedConfig:)` at `0x1CD0C0` reaches the bank configuration builder `0x1CDFE0`, which calls `OctopusContainer.initialize(with:)` at `0xE7B9C` (`0x1CEF58`). The supplied config is copied into the Octopus singleton. `0xE7B9C` can construct `RealOctopusService` through `0xBECFC` or `NotSelectedForPilotOctopusService` after a pilot-percentage/UserDefaults check. The default `OctopusConfig` initializer at `0xE8C30` contains a `localhost` placeholder; it does not establish the active host because the bank path supplies its own config.

`RealOctopusService` constructs a `NetworkService` object and installs request-success/failure listeners (`0xBF5B8…0xBF6C4`). Its scan start path `0xC089C` reaches `0x37370`, which builds `CaseExecutor` and `RecurringCaseExecutor`. `0x40430` flattens control groups into cases, and `0x42DEC`/`0x4097C` schedule asynchronous work. This proves an executable registration and scheduling path in the image. Whether this app build enters it on a device depends on initialization, pilot selection, and runtime state.

## The 20 registered cases

All rows below are **static**. A case name is not a substitute for its actual predicate; details after the table describe the important mismatches.

| Group | Case ID | Case type | Implementation | Observed input or API |
| --- | --- | --- | ---: | --- |
| Jailbreak | `CDV-iSC-1-1` | CreatedFileJailbreakDetectionCase | `0x3C3F4` | Darwin `stat` syscall 188 over 44 path entries |
| Jailbreak | `CDV-iSC-1-2` | WriteFileJailbreakDetectionCase | `0x38878` | Write `/private/cdv1.txt`, then remove it |
| Jailbreak | `CDV-iSC-1-3` | OpenURLSchemeJailbreakDetectionCase | `0x3C7A0` | `UIApplication.canOpenURL:` for `cydia`, `sileo`, `zbra` |
| Jailbreak | `CDV-iA-1-4` | SSHJailbreakDetectionCase | `0x3874C` | Try `socket`/`bind`/`listen` on port 22 |
| Jailbreak | `CDV-iSC-1-5` | SymbolicLinkJailbreakDetectionCase | `0x3CFC8` | `URLResourceValues.isSymbolicLink` for seven paths |
| Emulator | `CDV-iSC-2-1` | TargetEnvironmentSimulatorDetectionCase | `0x3956C` | This ARM64 build emits an empty result; no environment read observed in this function |
| Emulator | `CDV-iSC-2-2` | DeviceModelSimulatorDetectionCase | `0x38B28` | Device model string compared with `x86_64`/`i386` |
| Emulator | `CDV-iSC-2-3` | TempDirectorySimulatorDetectionCase | `0x3AE5C` | Temp-directory URL matched against `.*[Ss]imulator.*` |
| Runtime integrity | `CDV-iSC-3-1` | SSLPinningRemovalDetectionCase | `0x40030` | Synthetic `NSURLAuthenticationChallenge` sent to local delegate; disposition checked |
| Runtime integrity | `CDV-iSC-3-2` | LoadedMaliciousLibrariesDetectionCase | `0x3E97C` | VM regions and `proc_regionfilename` matched to 11 patterns |
| Runtime integrity | `CDV-iSC-3-3` | FunctionsHookedByDefaultDetectionCase | `0x38D7C` | Bytes at `task_threads` checked for ARM64 indirect-branch pattern |
| Runtime integrity | `CDV-AA-3-7` | MockLocationDetectionCase | `0x38328` | `CLLocation.sourceInformation.isSimulatedBySoftware` after service/auth checks |
| Reverse engineering | `CDV-iSC-4-1` | ExistingFileReverseEngineeringToolDetectionCase | `0x3E5E8` | `NSFileManager.fileExistsAtPath:` on nine paths |
| Reverse engineering | `CDV-iSC-4-2` | OpenedPortReverseEngineeringToolDetectionCase | `0x38FB0` | Try `bind`/`listen` on port 27042 |
| Debug | `CDV-iSC-7-1` | PtraceDebugDetectionCase | `0x3AAF4` | `sysctl([CTL_KERN,KERN_PROC,KERN_PROC_PID,pid])`, test `P_TRACED` |
| Debug | `CDV-iA-7-2` | ParentPidDebugDetectionCase | `0x39190` | `getppid() == 1` is the clean branch; otherwise record `ppid` |
| File integrity | `CDV-iSC-8-1` | BundleFileIntegrityDetectionCase | `0x3B16C` | Compare `mainBundle.bundleIdentifier` with `OctopusConfig` expected ID |
| File integrity | `CDV-iSC-8-2` | ProvisionProfileIntegrityDetectionCase | `0x3BA08` | Read `embedded.mobileprovision`, SHA-256, compare with config |
| Remote access | `CDV-iSC-10-1` | OpenURLSchemeRemoteAccessDetectionCase | `0x3DF18` | `canOpenURL:` for six configured schemes |
| Other application | `CDV-iSC-13-1` | AppExistsDetectionCase | `0x3D7B4` | `canOpenURL:` for `itms-beta://check` |

The case IDs and types come from constructors `0x39CF4`, `0x39608`, `0x3A534`, `0x3A1C0`, `0x3861C`, `0x39970`, and `0x3714C`. The master constructor `0x3714C` also names JailbreakControl, EmulatorControl, RuntimeIntegrityControl, ReverseEngineeringToolControl, DebugControl, FileIntegrityControl, RemoteAccessControl, and OtherApplicationControl.

## Detector details and caveats

### Jailbreak and reverse-engineering indicators

`0x3C3F4` first calls direct Darwin `SVC 188` for `/Applications/Cydia.app`, then checks 43 more Swift-string entries through the same syscall. The local iPhoneOS SDK defines number 188 as `SYS_stat`. A successful stat creates a result detail with key `filePath`. The array contains duplicates and some entries lacking a leading `/`; preserve those exact spellings when interpreting coverage. The complete ordered 44-entry list is in [indicator-sets.json](../evidence/indicator-sets.json).

`0x38878` attempts to write `cdv` into `/private/cdv1.txt`; `0x3D40C` calls `removeItemAtPath:error:` afterwards. Error and success paths deliver different `JailbreakDetectionResult` values. This is a restricted-directory write probe, not just a string check.

The URL-scheme case runs on the main queue and calls `UIApplication.canOpenURL:` for `cydia`, `sileo`, and `zbra` (`0x3C7A0`). The symlink case checks reachability and `NSURLIsSymbolicLinkKey` on `/Library/Ringtones`, `/Library/Wallpaper`, `/usr/arm-apple-darwin9`, `/usr/include`, `/usr/libexec`, `/usr/share`, and `/Applications` (`0x3CFC8`).

Both port cases use helper `0x3CC48`, which tries to bind and listen on `0.0.0.0` and returns whether that attempt succeeded. `0x3874C` uses port 22; `0x38FB0` uses port 27042. A failed bind is **not by itself proof** that an SSH or Frida process is running; permissions or another service could also cause failure. The reverse-tool file case checks paths including `/usr/sbin/frida-server`, `frida-agent.dylib`, Substrate and `cynject` (`0x3E5E8`).

### Runtime, debugger, and environment

`0x3E97C` compiles 11 regex patterns, enumerates process VM regions through `vm_region_recurse_64`, obtains pathnames with `proc_regionfilename`, and records matches. Patterns include Frida, Substrate, Cycript, and a `/cy-*.dylib` form; see the exact pattern list in [indicator-sets.json](../evidence/indicator-sets.json). `0x38D7C` compares bytes of `task_threads` to an ARM64 indirect-branch opcode mask and emits a `HookedSystemFunction` detail on its matching branch. This is local hook evidence, not proof every system function is measured.

`0x40030` creates an ephemeral URL session and a synthetic authentication challenge for `localhost:8080`, then invokes `OctopusURLSessionDelegate.URLSession:didReceiveChallenge:completionHandler:`. Callback `0x3FCFC` expects disposition `2` and records `AuthChallengeDisposition` when it differs. This is a local pinning self-test; it does not show the app making an actual network TLS request in this path.

`0x3AAF4` uses the four-int sysctl MIB for `KERN_PROC_PID` and checks the `P_TRACED` bit. `0x39190` records a non-1 parent PID. `0x38B28` checks model strings `x86_64`/`i386`, `0x3AE5C` searches `NSFileManager.temporaryDirectory.absoluteString` for the simulator regex, and `0x38328` checks CoreLocation's simulated-source bit when location services and authorization permit. In contrast, the registered TargetEnvironmentSimulator case `0x3956C` has an empty-result path in the examined ARM64 implementation.

### File identity and application schemes

`0x3B16C` checks a configured expected bundle ID against `NSBundle.mainBundle.bundleIdentifier`; the mismatch detail key is `bundleID`. `0x3BA08` reads `embedded.mobileprovision`, computes SHA-256 and compares its encoded form with the configured provision-profile hash; a mismatch detail key is `provisionProfile`. The code paths inspected do not establish an executable-text hash check.

RemoteAccessControl checks six URL schemes, including `anydesk://check` and several TeamViewer/SandStudio-style schemes. OtherApplicationControl checks `itms-beta://check` (TestFlight). The IPA `LSApplicationQueriesSchemes` includes the three jailbreak schemes and all six remote-access scheme names, but **does not include `itms-beta`**. The effect of that omission on this case needs device validation. The exact scheme lists are in [indicator-sets.json](../evidence/indicator-sets.json).

## Result, response, and limits

The cases create typed `*DetectionResult` values with detail keys such as `filePath`, `port`, `openURL`, `ppid`, `bundleID`, and `provisionProfile`, then call completion closures. `CaseExecutor` packages case results, errors and elapsed time (`0x41160`); `RecurringCaseExecutor` exists in the same service. `RealOctopusService` owns a `NetworkService` and registers request-success/failure listeners. The static chain `CaseExecutionResult[] → 0xD3684 → 0xCF424 → UploadScanResultRequestDTO → /device/scanResults → NetworkService 0x6794C → URLSession.dataTask` is established. The separate `/device/checkup` request, conditional encryption/signature, and response processing are mapped in [NETWORK_CRYPTO.md](network-and-crypto.md). Exact runtime result values, backend decisions, and on-screen app action are **not observed**. A client-side detection must not be described as a server-enforced block.

The library has no device-runtime observation in this report. Configuration is injected through `SealContainer` and can choose a non-active pilot service, so registration of 20 cases does not establish that all 20 execute for this installation. The client also contains a [server-task handler registry](network-and-crypto.md#server-directed-task-support) for log upload, iOS attestation, client actions, and a fatal-app task. No production task or app reaction was observed. The IPA filename's `AppAssassin` label does not prove which internal component supplied each rule; the code and metadata above belong to the `AbbOctopus` module in this exact framework.

## Next verification

1. Audit field-level serialization of `UploadScanResultRequestDTO` and its result filter, then trace server response policy and local app action separately.
2. Recover the effective `OctopusConfig` for this installed build, including pilot selection, expected bundle ID/profile hash, and whether remote cases are enabled. Do not copy encryption keys into a public report.
3. Validate representative cases on an authorized iOS device. In particular, test the port-check polarity and the `itms-beta` query-scheme discrepancy.
4. Separately inspect `IdentifySDK` and `ABBSentryImp` if the intended scope is every protection component in the IPA rather than the loaded `IBAMobileBankSecuritySuite` image.
