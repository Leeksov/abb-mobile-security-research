# ABB Mobile Security Suite · iOS protection research

<p align="center"><strong>A static map of the protections, reporting paths, and security services in ABB mobile 10.13.0.</strong></p>

> [!IMPORTANT]
> This repository documents **client code**, not observed device behavior or a server enforcement policy. It contains no IPA, Mach-O, IDA database, keys, or live traffic.

| Sample | Scope | Evidence |
| :--- | :--- | :--- |
| ABB mobile `10.13.0` (`987`), `iba.mobilbank` | `IBAMobileBankSecuritySuite` ARM64 image, primarily `AbbOctopus` | Static bytes, IDA decompilation and xrefs, IPA metadata |
| 20 registered cases in 8 `Control` groups | Additional screen, network-state, call, attestation, and server-task services | Function addresses refer to this exact image at base `0x0` |

## Start here

```mermaid
flowchart LR
  App[ABB mobile] --> Seal[SealContainer]
  Seal --> Config[OctopusContainer + config]
  Config --> Pilot{Pilot selection}
  Pilot -->|selected| Real[RealOctopusService]
  Pilot -->|other path| Inactive[NotSelectedForPilotOctopusService]
  Real --> Cases[8 Control groups<br/>20 registered cases]
  Real --> Services[Other security services]
  Cases --> Executor[CaseExecutor]
  Executor --> Result[CaseExecutionResult]
  Result --> Scan["POST path: /device/scanResults"]
  Real --> Checkup["/device/checkup"]
  Scan --> Network[NetworkService → URLSession]
  Checkup --> Network
```

The **20** count covers cases explicitly constructed by the `Control` registries. It is not a count of all security code in the framework. A further `NetworkPayloadFridaServerDetectionCase` type is present in Swift metadata, but its execution path has not been established.

## Research map

| Read | What it answers |
| :--- | :--- |
| [Architecture](docs/architecture.md) | How initialization, cases, auxiliary services, and transport relate |
| [Detection cases](docs/detection-cases.md) | All 20 registered case IDs, APIs, predicates, and caveats |
| [Other mechanisms](docs/other-mechanisms.md) | Screen capture, VPN/proxy, call state, App Attest, server tasks, extra Frida type |
| [Network & cryptography](docs/network-and-crypto.md) | Scan-results/checkup requests, conditional encryption/signature, response path |
| [Evidence & limits](docs/evidence-and-limits.md) | Sample hashes, confidence rules, remaining questions |
| [Indicator sets](evidence/indicator-sets.json) | Exact path, regex, and URL-scheme lists recovered from the image |

## Findings at a glance

```mermaid
flowchart TB
  subgraph Cases[Registered detections]
    Jail[Jailbreak · 5]
    Env[Simulator · 3]
    Runtime[Runtime integrity · 4]
    RE[Reverse tools · 2]
    Debug[Debug · 2]
    File[File identity · 2]
    Remote[Remote access · 1]
    Other[Other app · 1]
  end
  subgraph Additional[Outside the case registry]
    Capture[Screen capture]
    VPN[VPN / proxy]
    Calls[Call state]
    Attest[App Attest]
    Tasks[Server task handlers]
  end
```

Two easily misread details: the port probes attempt to **bind/listen**, so a bind failure alone does not identify a specific process; and the registered `TargetEnvironmentSimulatorDetectionCase` returns an empty result in the reviewed ARM64 implementation. See [detection details](docs/detection-cases.md#detector-details-and-caveats).

## Reproducibility

The source IPA has SHA-256 `6897e4568e031dedecc157ae09fbac280d52ad7d450a1774df68c8aefcef1e9f`. The reviewed framework has SHA-256 `26e5d28d5eb5b78999c468bf3a2d5ebf5ffe9c185c10e508dc65b8ec819570ad`. Addresses and conclusions are scoped to that binary and may change with another build.

The repository is a research notebook, not a bypass or patch kit. [Evidence & limits](docs/evidence-and-limits.md) explains what would need runtime validation before claiming a check executes or blocks a user.
