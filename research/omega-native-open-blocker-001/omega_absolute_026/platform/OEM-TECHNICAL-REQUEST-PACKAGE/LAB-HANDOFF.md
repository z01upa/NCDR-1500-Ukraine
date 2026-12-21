# Authorized lab work order — draft only; no external contact

**Question:** Is there a licensed unmodified head unit/reference platform matching 313203739 / 9226471 / 5WK76630, and an application SDK compatible with its CE 2.12 SH-4 ABI? The answer may be “not held”; please identify the relevant custodian or document number rather than substituting a nearby device.

| Evidence class | Return a redacted reference or a permissible observation | Does not qualify |
|---|---|---|
| Assembly applicability | Document issuer, number, revision, applicable board assembly number/revision; variant coverage | Matching NCDR name, UR6 or case label alone |
| Board bus contract | Applicable schematic/specification reference, device selection at 0x12000000, valid access width/mode and defined initialization/availability; whether any behavior is unspecified | Generic SH7751R manual, family part number, inferred reset byte |
| Boot environment | Board/BSP identifier, matching boot procedure and licensed media/platform; separate passive observations from two fresh stationary sessions | A prefix started mid-kernel, emulator-only state, cached UI |
| Application build | OEM Export SDK identifier, target ABI, historical toolchain + headers, CRT/import libraries in licensed custody; two clean builds of the authorized original seven-source package, report machine/subsystem/imports and binary digests | Any SuperH compiler, matching import names alone, generic Win32 |
| System handoff | Session-specific evidence of normal FILESYS/W32A registration and process/thread context. A read-only client can then be assessed by the provider lane; never substitute result from host. | Offline byte match, fake handle, hash in lieu of native provenance |
| Publication | Authority and allowed scope for redacted findings; no rights assumed to redistribute documents. | ROM, SDK, keys, device serial, VIN or original map files posted to GitHub |

A document index can unblock an archive lookup without proving a working system. A machine contract can justify an independent compatibility test without proving native execution. Separate issuer evidence, scope and repeatability in any record. If unavailable, return what is missing and why; no request for additional logs from the vehicle owner.

**Routing, draft only:** [Opel Ukraine support](https://www.opel.ua/tools/contact.html) for referral to an authorized repairer; [Opel technical information for professionals](https://public.servicebox-parts.com/cgv/OV/DOCTECH_ctc_en.pdf), printed pages 4–5, distinguishes Legacy TIS2WEB/newEPC (O-06) from the O-10A parts catalogue. Neither offering promises PCB schematics or a CE SDK. Do not buy access simply to test this. [AUMOVIO Aftermarket referral](https://www.aumovio.com/en/general-information/contact.html) is a candidate archive route, not evidence of custody. [Lattice technical support](https://www.latticesemi.com/Home/Support/TechnicalSupport.aspx) can qualify a package marking, not Siemens-specific board behavior. No addresses, tickets, calls or messages were submitted.
