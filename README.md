# FoxTrace

Firefox-only digital forensics research workbench. **v0.7.0 research preview — not qualified for operational evidence collection or court use.**

## Current implementation

Offline analysis of an explicitly selected, consistently acquired Firefox profile. Extracts individual Places history visits and bookmark creation records, keeps raw timestamps and row provenance, preserves selected database/WAL/SHM files and SHA-256 hashes, and writes a JSONL timeline plus manifest. SQLite opens only a disposable working copy. No network, telemetry, installation on the evidence system, privilege escalation, credential extraction, automatic profile discovery or background collection.

## Downloads

See [GitHub Releases](https://github.com/tobiasGuta/FoxTrace/releases) for versioned Windows and Linux x86-64 research previews, when published. Extract the full archive and verify its SHA-256 against a trusted reference. Releases are unsigned research builds; physical media and operational forensic use remain unqualified. GitHub Actions builds on both OSes, runs tests and uploads artifacts; a separate gated publishing job publishes only after both builds pass.

## Run

Requires Python 3.11+ on the analysis workstation, or a separately built portable executable. On a trusted workstation:

    python3 foxtrace.py analyze --profile /path/to/acquired/profile --output /path/to/USB/case-001 --authorized
    python3 foxtrace.py verify --case /path/to/USB/case-001
    python3 -m unittest discover -s tests -v

Output must be a new directory under an existing parent outside the evidence profile. Never point output at the investigated disk. Failed cases retain an INCOMPLETE marker; do not use them as complete reports. The operator must ensure acquisition consistency and authorization. No live copying of a running browser is qualified.

## HTTP Cache2 metadata (Phase 04C)

A separate, read-only single-file examiner for previously acquired unencrypted Cache2 entries, versions 3 and 4. It reads the big-endian footer, computes the 256 KiB chunk count and header position, bounds the metadata and key lengths, checks NUL-delimited elements and verifies Mozilla's noncryptographic lookup2 metadata checksum. It reports source SHA-256, key SHA-1, optional filename consistency, raw fields, UTC timestamps and the origin only for unscoped keys. It does not export bodies, raw keys, HTTP headers, or scoped context data. Chunk hash validation, cache index analysis, encrypted entries, older versions and real Firefox profiles are not qualified. Input is limited to 20 MiB, metadata to 1 MiB. No live acquisition or automatic discovery; this report is separate from the staged custody journal.

    python3 foxtrace.py cache-fixture --output cache-fixture-001
    python3 foxtrace.py cache-examine --file cache-fixture-001/entry-v3.cache --output cache-report-v3.json --authorized
    python3 foxtrace.py cache-verify --file cache-fixture-001/entry-v3.cache --output cache-report-v3.json --authorized

Repeat with entry-v4.cache and a separate output. Synthetic fixtures contain 14 data bytes and one chunk hash. Metadata checksums do not validate resource bytes; SHA-256 compares the whole source with a separately trusted digest. Source: [Mozilla cache documentation](https://firefox-source-docs.mozilla.org/networking/cache2/doc.html), [metadata implementation](https://searchfox.org/firefox-main/source/netwerk/cache2/CacheFileMetadata.cpp), [header](https://searchfox.org/firefox-main/source/netwerk/cache2/CacheFileMetadata.h), [hash implementation](https://searchfox.org/firefox-main/source/netwerk/cache2/CacheHashUtils.cpp), [Jenkins lookup2](https://burtleburtle.net/bob/hash/evahash.html).

## Download and extension metadata (Phase 04B)

Download observations are extracted from verified staged Places cases. Transition type 7 visits and URL-level download annotations are reported separately; repeated downloads can share one place ID. Metadata state, endTime (milliseconds), size and deleted flag are interpreted conservatively, with unknown/malformed values distinguished. Local destination paths are not exported. Completion metadata does not prove the file remains present or was executed. Legacy schemas and live acquisition are out of scope.

The independent extensions.json examiner reports add-on identifiers, versions, recorded state, timestamps and selected permission categories/counts. Required, optional and requested permission metadata are separate; these are not verified runtime grants. Host patterns are summarized, and paths, source URLs and storage are excluded. No signature validation or maliciousness verdict is attempted. Both reports are separate from the case journal and can be reproduced against supplied evidence. Use trusted analysis workspaces; download examination uses a disposable working directory beside the staged case on investigator-controlled storage.

Synthetic exercise (new paths only):

    python3 foxtrace.py metadata-fixture --output metadata-fixture-001
    python3 foxtrace.py preserve --profile metadata-fixture-001/profile --output case-metadata-001 --authorized --operator LAB --source-id S2 --acquisition-ref A2
    python3 foxtrace.py download-examine --case case-metadata-001 --output download-report-001.json --authorized
    python3 foxtrace.py download-verify --case case-metadata-001 --output download-report-001.json --authorized
    python3 foxtrace.py extension-examine --file metadata-fixture-001/extensions.json --output extension-report-001.json --authorized
    python3 foxtrace.py extension-verify --file metadata-fixture-001/extensions.json --output extension-report-001.json --authorized

Expected: 2 download visits, 2 URL-level annotations, 1 add-on. Sources: [Mozilla Places transition enum](https://searchfox.org/firefox-main/source/toolkit/components/places/nsINavHistoryService.idl), [Mozilla download history design](https://bugzilla.mozilla.org/show_bug.cgi?id=1381411), [Mozilla XPIDatabase](https://searchfox.org/firefox-main/source/toolkit/mozapps/extensions/internal/XPIDatabase.sys.mjs). Actual Firefox-generated profiles remain unqualified.

## Firefox session research (Phase 04A)

A separate read-only session examiner accepts one explicitly selected, previously acquired Mozilla JSONLZ4 file. No automatic discovery, live browser access or raw session exports. It validates the eight-byte mozLz40 magic, little-endian output size and raw LZ4 block; input is limited to 20 MiB and decoded data to 16 MiB. Reports describe top-level open windows, tabs, selected entries and origin-only navigation observations, with JSON pointers and a SHA-256 source digest. Paths, query strings, fragments, userinfo, titles, cookies, form data and storage are not exported. Non-HTTP(S) origins are omitted. Closed tabs/windows, nested frames and complete navigation timelines are out of scope. Source files may contain private data; retain and protect them independently. Session reports are separate from staged Places cases and their custody journals.

On a trusted analysis workstation, run a synthetic exercise with a new fixture directory and separate report file:

    python3 foxtrace.py session-fixture --output session-fixture-001
    python3 foxtrace.py session-examine --file session-fixture-001/sessionstore.jsonlz4 --output session-report-001.json --authorized
    python3 foxtrace.py session-verify --file session-fixture-001/sessionstore.jsonlz4 --output session-report-001.json --authorized

Verification reproduces the report against supplied evidence, not proof of authenticity. A session entry is a snapshot observation, not a verified visit or exact event time. The fixture is synthetic and uses literal-only LZ4 encoding; match decoding has dedicated handcrafted tests. This decoder is not independently fuzzed or qualified against actual Firefox profiles. References: [Mozilla Session Restore](https://firefox-source-docs.mozilla.org/browser/components/sessionstore/docs/index.html), [SessionStore API](https://firefox-source-docs.mozilla.org/browser/components/sessionstore/docs/api.html), [LZ4 block format](https://github.com/lz4/lz4/blob/dev/doc/lz4_Block_format.md).

## Staged case workflow (Phase 03B)

Use the executable instead of Python if desired. Run only on a trusted workstation with already acquired, quiescent evidence. For a completely synthetic exercise, create a new fixture and case under an existing lab directory:

    python3 foxtrace.py fixture --output lab-fixture
    python3 foxtrace.py preflight --profile lab-fixture --output case-lab
    python3 foxtrace.py preserve --profile lab-fixture --output case-lab --authorized --operator LAB --source-id S1 --acquisition-ref A1
    python3 foxtrace.py inspect --case case-lab
    python3 foxtrace.py examine --case case-lab --authorized
    python3 foxtrace.py verify --case case-lab

The legacy analyze command remains supported. Staged cases use acquisition.json, evidence/, custody/0001.json, and after examination analysis/ and custody/0002.json. Record the printed custody head independently after each step. The two event files are hash-linked, not signed, and cannot authenticate the operator, detect a complete rewrite without a trusted external anchor, or prove actual transfers. No concurrent writers or automatic repair; incomplete cases must be retained for review. Preflight estimates storage and validates source structure; it does not reserve space or certify write permissions. The fixture is a minimal synthetic schema, not a real Firefox-generated profile. Do not use live profiles. Release publication is version-aware: approved main commits with [release preview] trigger the gated job; manual dispatch is also supported.

## Phase 03: evidence copy and provenance (initial stage)

Optionally provide all three operator-entered identifiers: --operator LAB-OP --source-id TEST-001 --acquisition-ref LOG-001. Use pseudonymous identifiers where possible. The manifest records copy start/verified UTC times and these references; they do not prove identity, original acquisition time, or authenticity. Keep an independent signed custody record. Omitting all three fields is supported for lab compatibility.

Copying is exclusive and bounded to the inventoried size, checks hashes of copied bytes and destination, flushes and fsyncs each evidence file, and compares source inventories. This does not make acquisition atomic, guarantee persistence after power loss, or defend against a hostile live host. Only already acquired quiescent profiles are supported.

## Portable USB deployment (Phase 02)

Build on a trusted system, not the investigated computer. No physical USB drive is required for development. Use an isolated virtual environment with Python 3.13 and install the build dependency:

    python -m pip install -r requirements-build.txt
    python -m unittest discover -s tests -v
    python tools/build_portable.py

The build script creates a platform-specific onedir bundle, tests it after relocation with a synthetic profile and separate output directory, records SHA-256 file checksums, and archives the bundle under dist/. Build on each target OS/architecture. GitHub Actions is configured to build and test Linux x86-64 and Windows x86-64 candidates; see the Actions tab for actual results.

Extract the entire archive into a directory named FoxTrace on investigator-controlled media. Keep the executable and its _internal directory together. Use a Linux filesystem supporting symbolic links and execution permissions for Linux (e.g. ext4); FAT/exFAT and noexec mounts are not qualified for Linux bundles. Linux builds depend on compatible system libraries. Windows ZIP bundles must be extracted, not executed from the archive. No installation, one-file extraction, autorun or privilege escalation.

Suggested layout (a regular folder can simulate USB media):

    InvestigatorMedia/
      FoxTrace/
        foxtrace or foxtrace.exe
        _internal/
        SHA256SUMS
        FIELD-USE.md
      cases/

Create cases/ explicitly on investigator-controlled storage. Supply the absolute path to a new case directory with --output. FoxTrace does not automatically detect removable media or encryption. Case manifests record the case directory name, analysis start and completion UTC timestamps, and the operator's assertion of prior acquisition; these are not independently verified acquisition times or a complete chain of custody. Maintain a separate signed custody log. Checksums are not signatures; obtain the archive and reference hashes through a trusted channel.

See [field-use instructions](docs/FIELD-USE.md). Physical media, real profiles, signing and live acquisition remain unqualified.

Recommended field workflow: obtain authorization; document system state; acquire a consistent snapshot using qualified tools and appropriate write protection; hash and retain it; analyze the acquired profile on a trusted workstation; record the tool version and case hashes. A USB executable on an active examined host can cause OS logs, access-time changes, and other side effects, and the host may be compromised. FoxTrace does not promise zero writes or trustworthy live execution. Do not bypass system restrictions. No automatic collection from other users.

## Evidence boundaries

- Only Places logical committed records; no cookie values, login secrets, session tokens, deleted-record recovery, cache analysis or full session decoding in staged cases. A separate origin-only session examiner is available.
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
