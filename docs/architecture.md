# Architecture and data flow

## Initialization

```mermaid
sequenceDiagram
  participant App as ABB mobile
  participant Seal as SealContainer
  participant Oct as OctopusContainer
  participant Service as RealOctopusService
  participant Exec as CaseExecutor
  App->>Seal: initializeContainer(config:signedConfig:)
  Seal->>Oct: initialize(with:)
  alt selected for pilot
    Oct->>Service: construct with config
    Service->>Exec: schedule Control cases
  else not selected
    Oct-->>App: NotSelectedForPilotOctopusService
  end
```

The bank initialization entry is `0x1CD0C0`; the config builder at `0x1CDFE0` reaches `OctopusContainer.initialize(with:)` at `0xE7B9C`. `RealOctopusService` is constructed at `0xBECFC`; its start path at `0xC089C` reaches the case builders through `0x37370`. Pilot selection means that case registration in the image does not prove execution on every device.

## Results and transport

```mermaid
flowchart LR
  C[Detection case] --> R[Typed DetectionResult]
  R --> E[CaseExecutor]
  E --> F[Filter / deduplicate<br/>0xD3684]
  F --> DTO[UploadScanResultRequestDTO]
  DTO --> S["/device/scanResults"]
  S --> N[NetworkService]
  N --> U[URLSession.dataTask]
  X[Checkup state] --> Q[DeviceCheckupRequestDTO]
  Q --> P["/device/checkup"]
  P --> N
  N --> Response[Response decode]
  Response -.-> Tasks[Server-task handlers]
```

The scan-result request builder is `0xCF424`; checkup is `0xCFC2C`. Network sender specializations use `JSONEncoder`, a conditional `application/oej` branch, optional signing, then `URLSession.dataTaskWithRequest:`. The response handler at `0x93350` has an AES-CBC decrypt branch for `application/oej` and decodes `DeviceCheckupResponseDTO`. The dotted response-to-task edge denotes a **research question**, not a proved dispatch path. See [network and cryptography](network-and-crypto.md).

## Boundaries

`IBAMobileBankSecuritySuite` contains `AbbOctopus`, `AbbSealMFA`, `AbbJOSESwift`, and `AbbLogVault`. A crypto primitive present in one module cannot automatically be assigned to an Octopus report. `IdentifySDK` and `ABBSentryImp` are separate binaries in the IPA and are outside this framework-focused review.
