# NemesIIS (CVE-2026-142748) Indicators of Compromise

Consolidated indicators of compromise for NemesIIS, the pre-authentication code injection flaw in ASP.NET on .NET Framework (CVE-2026-142748), collected from public vendor reporting and attributed per indicator.

## Contents

| File | Description |
|---|---|
| [NemesIIS_IOC_Summary.md](NemesIIS_IOC_Summary.md) | Request patterns, host artefacts, network indicators, file hashes, fixed builds, sources, limitations and change log |
| [LICENSE](LICENSE) | Apache License 2.0 |

## Updates

The summary is a living document. An automated task reviews public reporting every hour and commits only when indicators or facts have changed. The "Last updated" field and the change log in section 12 of the summary show the current state.

## Notes on use

- All network indicators are defanged.
- Request patterns and host artefacts are the most durable indicators. IP addresses, ports and domains rotate quickly and are intended for retrospective log searches, not for blocking.
- Every indicator carries a source key that resolves to the original vendor publication. Check the original sources before acting on an indicator; vendor posts are being revised several times a day.
- Updates are generated automatically and are not individually reviewed by a person.
- The document lists its own limitations, including sources that could only be partially retrieved.

## Classification

TLP:CLEAR. All content is derived from public sources.

## Licence

Copyright 2026 Christoph Gruber

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE). The indicators themselves originate from the publications listed in the summary and remain attributed to their sources.

## Author

Christoph Gruber
