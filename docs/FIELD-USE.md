# FoxTrace field-use candidate — not operationally qualified

Use only explicitly authorized, consistently acquired Firefox profile copies. Do not launch Firefox on the evidence disk or use FoxTrace to acquire a running profile. Use appropriate qualified imaging/snapshot tools and write protection first; document source identifiers, authorization, operator, acquisition time, acquisition method and transfers in an independent custody record.

1. On a trusted analysis system, verify the bundle against separately trusted reference hashes. Extract the entire platform-specific bundle. Do not separate its executable from _internal.
2. Create a cases directory on investigator-controlled, preferably encrypted storage. A regular folder works for laboratory simulation. Use separate tool and evidence media where feasible.
3. Run the executable with explicit paths. Example Linux:
       /media/investigator/FoxTrace/foxtrace analyze --profile /mnt/acquired/profile --output /media/investigator/cases/case-001 --authorized
       /media/investigator/FoxTrace/foxtrace verify --case /media/investigator/cases/case-001
   Example Windows PowerShell:
       & 'E:\FoxTrace\foxtrace.exe' analyze --profile 'D:\Acquired\profile' --output 'E:\cases\case-001' --authorized
       & 'E:\FoxTrace\foxtrace.exe' verify --case 'E:\cases\case-001'
   Optional provenance flags: --operator LAB-OP --source-id TEST-001 --acquisition-ref LOG-001 (all three or none). Use externally recorded IDs; the manifest is not an authenticated custody log.
4. Preserve the case directory, independently record/sign its manifest hash, and document each transfer. Do not reuse an existing case directory. Treat INCOMPLETE cases as failed.
5. Eject removable media safely after closing all handles. Never publish real investigation records.

No Python installation is intended on the examined host. Linux requires compatible system libraries and a filesystem preserving executable bits and symbolic links; noexec mounts and exFAT are not qualified. Windows policy may prevent execution; do not bypass it. Host compromise, OS logs, access timestamps and filesystem effects are outside the tool's integrity guarantees. This is not a zero-write live acquisition tool.

Physical USB qualification checklist: dedicated lab VM/host, known synthetic profile, pre/post source hashes, relocated bundle, no installed Python required for execution, explicit output on test media, clean restart, safe removal, repeat on each supported OS and filesystem. Record OS/build, media/filesystem, tool hash, commands, results and observed side effects. No real evidence until independently qualified.

Session research: use session-examine only with a specifically selected previously acquired session file on a trusted workstation, a separate report path and --authorized. Session-verify reproduces the origin-only report from that file. Preserve source and report hashes in external custody records; session reports are not integrated into the staged Places case journal. Do not use a live profile or publish sensitive evidence.

Download and add-on research: analyze only verified staged Places cases and explicitly selected previously acquired extensions.json on a trusted workstation. Reports are separate from custody journals. The download examiner creates temporary working copies beside the staged case on investigator-controlled storage; do not run it directly on an examined system. Never use real evidence in public reports.

Cache2 research: explicitly select a previously acquired unencrypted v3/v4 entry, run cache-examine with --authorized and a separate report path, then cache-verify. Do not execute on an examined host. Raw cache bodies and headers may be sensitive; preserve separately. Metadata checksum verification is not body validation or authentication.

SQLite page research: pages-examine accepts an explicitly selected standalone acquired main file without sidecars, with a separate report path and --authorized. Do not remove sidecars to force acceptance. No row recovery, raw payload output or full B-tree validation. Use synthetic fixtures and retain evidence independently.

WAL research: use wal-examine only on explicitly selected acquired WAL files on a trusted workstation. Preserve the main database and all sidecars independently. This tool examines WAL structural metadata only and does not verify database pairing, replay frames or recover row contents. A stopped valid prefix is not proof of corruption.

Phase 06A: the analysis executable is the workstation CLI, not a field collector. The separately packaged FoxTrace Collector is a research preview for previously acquired Places files only. See COLLECTOR.md in the collector bundle or docs/COLLECTOR.md in source. Neither component is qualified for live collection.
