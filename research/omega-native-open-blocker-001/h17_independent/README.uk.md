# H17 independent environment audit

Base: 844ef80c3a14adaa5110c924f8947147cee2595b. BLOCKER 001 / NO_GO.

Independent source audit; no native ROM replay, no boot, no hardware, no additional firmware. Six agents not launched in this environment. Local execution environment did not provide a working ROM laboratory. The following results were computed from four source files fetched at the exact base commit, not from live module execution.

## Computed source scope

```json
{
  "report": {
    "scope": "source audit only; not ROM execution",
    "recovered": [
      "ddcore.dll",
      "ddraw.dll",
      "ddstub.dll",
      "gdisub.dll",
      "gwes.exe"
    ],
    "initialFactoryWithDDRAW": [
      "ddraw.dll",
      "gfx.dll"
    ],
    "attachMapped": [
      "coredll.dll",
      "ddraw.dll",
      "ddstub.dll",
      "gfx.dll"
    ],
    "windowProbeMapped": [
      "coredll.dll",
      "gfx.dll",
      "navigationrem.dll"
    ],
    "recoveredButAbsentFromAttach": [
      "ddcore.dll",
      "gdisub.dll",
      "gwes.exe"
    ],
    "freshVMPerFactory": true,
    "freshVMPerAttach": true,
    "ordinaryRunResetsState": true,
    "resumeInterfaceExists": true,
    "attachUsesResume": false,
    "nativeBootProven": false,
    "release": "NO_GO"
  },
  "tests": [
    {
      "name": "baseline",
      "pass": true
    },
    {
      "name": "missing reset",
      "pass": true
    },
    {
      "name": "changed attach context",
      "pass": true
    },
    {
      "name": "missing recovered module",
      "pass": true
    }
  ],
  "blobs": {
    "recover": "293c790385ff2e5079862e902868c643a81ed5cd",
    "boundary": "ed44229c2593e93c5f6ea0ebd7d68c89db217b1e",
    "graphics": "878b99faddac69d32da3b43eca5c0fa03e87e772",
    "vm": "e16add6e10f5c7e9e52b2af2b1b7265968331020"
  }
}
```

H16 recovery output is not the same as the mapped set used by its experiments. The two attach probes instantiate separate Cold VMs. Ordinary VM.run uses _prepare_run, which clears RAM/registers/unique/events. The interpreter has an explicit resume interface, but the H16 attach probes do not use it. A saved slice alone would not supply CE kernel, process lifecycle, display driver or service registration. The H16 experiment is designed to stop at expected external transfers, not to demonstrate a complete process attach. No failed service on a running NCDR was observed.

## System dependencies and gates

- NK/process startup, initialized COREDLL and GWES: absent evidence of a completed startup. Earlier 001E-NATIVE-ENVIRONMENT.uk.md records that the NK package does not cover the reset vector. Do not equate the addressed image with a complete boot.
- DDRW: H16 reports reaching CreateAPISet boundary, not RegisterAPISet completion. Do not invent handles or dispatcher tables. Actual service availability requires initialized matching CE environment.
- DirectDraw: Microsoft CE 3.0 [DirectDrawCreate](https://learn.microsoft.com/en-us/previous-versions/ms939438(v=msdn.10)) documents an output interface pointer on success. Entry is not success. CE .NET 4.2 [CreateSurface](https://learn.microsoft.com/en-us/previous-versions/windows/embedded/ms893918(v=msdn.10)) and [DrvEnableDriver](https://learn.microsoft.com/en-us/previous-versions/ms918701(v=msdn.10)) describe separate surface and display-driver requirements; use as cross-version context, not exact NCDR ABI evidence. Require surface creation, attach, a genuine original draw, then pixel change separately.
- GetTickCount: [CE 3.0 API](https://learn.microsoft.com/de-de/previous-versions/ms908465(v=msdn.10)) and [CE 5.0 SC_GetTickCount](https://learn.microsoft.com/en-us/previous-versions/windows/embedded/aa447022(v=msdn.10)) document elapsed system time and OEM timer dependency. H16 stops before consuming compressed input. No native decompression or data rejection established.
- MP0: retain 0x00028012 as a caller-owned control key. Live spatial selection, provider read, native inflate and callback are still unproved; +64 remains incompatible at the tested predicate. Do not promote the author profile on a header-only check.

## Next experiments, ordered by evidence value

1. Review existing ROM metadata for documented startup/driver dependencies and whether a complete matching CE session is possible with current material; stop at missing prerequisites, no synthetic system responses.
2. Preserve original positive control and separate initialized-process evidence from an isolated CPU slice. Do not treat replay checkpoints as a boot or registered service.
3. Require genuine service registration, valid DirectDraw object and attached surface, then original backend operation and actual pixel delta. Native graphics and host reconstruction must be labeled separately.
4. Independently investigate the author MP0 data contract and version field without changing stock validation. Do not require all graphics dependencies to proceed with offline author format work.

Reproduction: audit_h16_scope.mjs expects a local checkout of the base commit. The exact audit function and four self-check cases were executed in the connector JavaScript environment; the Node CLI wrapper was not executed there. No OEM bytes, ISO, firmware changes, hardware search or changes to main/v2.
