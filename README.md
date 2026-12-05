# FoxTrace

Firefox-only digital forensics research workbench. **v0.1.0 prototype — not qualified for operational evidence collection or court use.**

## Current implementation

Offline analysis of an explicitly selected, consistently acquired Firefox profile. Extracts individual Places history visits and bookmark creation records, keeps raw timestamps and row provenance, preserves selected database/WAL/SHM files and SHA-256 hashes, and writes a JSONL timeline plus manifest. SQLite opens only a disposable working copy. No network, telemetry, installation on the evidence system, privilege escalation, credential extraction, automatic profile discovery or background collection.

## Run

Requires Python 3.11+ on the analysis workstation, or a separately built portable executable. On a trusted workstation:

    python3 foxtrace.py analyze --profile /path/to/acquired/profile --output /path/to/USB/case-001 --authorized
    python3 foxtrace.py verify --case /path/to/USB/case-001
    python3 -m unittest discover -s tests -v

Output must be a new directory under an existing parent outside the evidence profile. Never point output at the investigated disk. Failed cases retain an INCOMPLETE marker; do not use them as complete reports. The operator must ensure acquisition consistency and authorization. No live copying of a running browser is qualified.

## Portable USB deployment

Build on a trusted system, not the investigated computer. For a preliminary portable bundle, install a reviewed and pinned PyInstaller version in an isolated build environment, then run:

    python -m PyInstaller --clean --onedir --name foxtrace foxtrace.py

Copy the entire dist/foxtrace directory to investigator-controlled media. Use the executable inside that directory (foxtrace.exe on Windows). Build separately on each target OS/architecture; Linux builds depend on compatible system libraries. No one-file extraction mode, autorun or installation. Packaging is a documented candidate, not a verified release. Use a separate encrypted evidence drive where feasible. Output location is operator-selected, not automatically verified as removable or encrypted.

Recommended field workflow: obtain authorization; document system state; acquire a consistent snapshot using qualified tools and appropriate write protection; hash and retain it; analyze the acquired profile on a trusted workstation; record the tool version and case hashes. A USB executable on an active examined host can cause OS logs, access-time changes, and other side effects, and the host may be compromised. FoxTrace does not promise zero writes or trustworthy live execution. Do not bypass system restrictions. No automatic collection from other users.

## Evidence boundaries

- Only Places logical committed records; no cookie values, login secrets, session tokens, deleted-record recovery, cache or session decoding yet.
- Firefox versions and schemas require real-profile validation. Unknown/missing tables or query errors fail rather than silently omit a report. Not every schema variation is detected.
- Stable before/after hashes are not proof of atomic capture. Hashes verify consistency, not authenticity. Sign/store manifests independently and keep an external chain-of-custody record.
- URLs, titles and raw Places databases can contain private information. Protect case files, never commit them or publish reports without review.
- 512 MiB per source file and 250,000 events are prototype bounds; hostile input resource isolation is not yet qualified.
- History does not establish identity, intention, or execution of a download. Private browsing, sync, and background activity may affect interpretation.

## Roadmap

1. Synthetic and real Firefox ESR/release test matrix, independently verified reference fixtures.
2. Qualified offline acquisition workflow and signed platform-specific portable bundles.
3. Session, download, cache and extension metadata parsers; version-aware contracts.
4. WAL analysis and recovery, explicit uncertainty, correlation, graphical workbench.
5. Independent forensic validation, malformed input fuzzing, USB hardware tests and operational review.

References: [Mozilla Places](https://firefox-source-docs.mozilla.org/browser/places/), [SQLite file format](https://sqlite.org/fileformat.html), [SQLite WAL](https://sqlite.org/wal.html), [NIST CFTT](https://www.nist.gov/itl/ssd/software-quality-group/computer-forensics-tool-testing-program-cftt).
