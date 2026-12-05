# FoxTrace Collector — research preview

## Boundary
The collector packages an explicitly selected, already acquired and quiescent Places
group. Do not point it at a live profile. It does not create a filesystem snapshot,
enforce write blocking, verify authorization independently, acquire other artifacts,
or perform forensic parsing. Read access and execution can change host state.
Use a trusted acquisition workstation and an independently documented acquisition.
No automatic discovery, credential extraction, installation, network or persistence.

## Package v1
New directory on investigator-controlled storage:

    package/
      artifacts/
        places.sqlite
        places.sqlite-wal  (if present)
        places.sqlite-shm  (if present)
      acquisition.json
      SHA256SUMS

An incomplete marker remains on failed collection. Rollback journals and SHM without
WAL are rejected. Stable before/after byte hashes do not prove atomicity or that
sidecars were originally captured together. Metadata timestamps and IDs are operator
assertions; source mtime is recorded but not restored. Files are sensitive even when
no parser is run. Use encrypted investigator-controlled storage as appropriate.
Trusted local directories, single operator, no adversarial concurrent modification.
File sync is attempted; crash durability of directory metadata is not guaranteed.

## Synthetic handoff
Run from the source checkout with an existing LAB directory. All output paths must
be new. Use only synthetic data for training:

    python3 foxtrace.py fixture --output "$LAB/collector-fixture"
    python3 collector.py pack --profile "$LAB/collector-fixture" --output "$LAB/package-001" --operator LAB --source-id S1 --acquisition-ref A1 --authorized
    python3 collector.py verify --package "$LAB/package-001" --authorized
    python3 foxtrace.py package-verify --package "$LAB/package-001" --authorized

Record manifest_sha256 independently at collection and use --expected-manifest-sha256
on the workstation verification command. Copy the entire package to trusted storage
and verify there. A successful verification is internal consistency, not authentication.
An attacker rewriting all files can evade unanchored checks.

For this phase only, the manual bridge is:

    python3 foxtrace.py analyze --profile "$LAB/package-001/artifacts" --output "$LAB/collector-analysis" --authorized

Use verified transferred package paths in a real lab. This creates a separate case;
there is no automatic cross-package custody linkage yet. Preserve external custody
records and original package independently. The collector only has pack and verify
commands. Onedir bundles need the full extracted executable and _internal directory.
No physical USB, no-Python host, live acquisition or court-use qualification claimed.

Windows metadata comparisons use separate before/after path and handle checks, with cross-API size comparison instead of cross-API file identity equality. This is not a race-proof file identity check; byte hashes remain mandatory.
