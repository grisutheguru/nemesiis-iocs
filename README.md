# NemesIIS (CVE-2026-142748) Indicators of Compromise

Consolidated indicators of compromise for NemesIIS, the pre-authentication code injection flaw in ASP.NET on .NET Framework (CVE-2026-142748), collected from public vendor reporting and attributed per indicator.

## Contents

| File | Description |
|---|---|
| [NemesIIS_IOC_Summary_2026-12-10.md](NemesIIS_IOC_Summary_2026-12-10.md) | Request patterns, host artefacts, network indicators, file hashes, fixed builds, sources and limitations. Status: 10 December 2026, 16:00 UTC |

## Notes on use

- All network indicators are defanged.
- Request patterns and host artefacts are the most durable indicators. IP addresses, ports and domains rotate quickly and are intended for retrospective log searches, not for blocking.
- Every indicator carries a source key that resolves to the original vendor publication. Check the original sources for updates; vendor posts are being revised several times a day.
- The document lists its own limitations, including sources that could only be partially retrieved.

## Classification

TLP:CLEAR. All content is derived from public sources.

## Author

Christoph Gruber
