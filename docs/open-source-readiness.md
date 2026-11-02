# Release readiness

**Repository visibility remains private. No release or tag is published by this checklist.** The source foundation and rehearsal tooling are prepared; the remaining owner and real-environment gates below prevent a claim that a public product release is ready. Product completion remains separate from repository preparation.

## Release preparation sequence

1. **Choose and review a candidate.** Select the source and documentation intended for the release, review privacy and third-party boundaries, and commit the selected scope through the normal pull-request process. Product work that is not included in the candidate needs its own review and verification.
2. **Resolve the remaining owner decisions.** All Toolify source code and examples in this candidate are MIT-licensed, subject to third-party component terms; the existing contribution terms remain in effect. A future commercial offering or separate licensing arrangement is optional and outside this candidate's scope. Review ownership rights and third-party notices before public distribution. Establish and exercise a private vulnerability-reporting route, and review historical paths, author metadata and operational observations for public disclosure.
3. **Verify the exact commit.** Run required CI and applicable controlled and real-host checks, recording the candidate commit, tested platform, results and limitations. Configured, skipped or canceled checks are not passes; reports from a different checkout or binary do not certify this commit.
4. **Rehearse source distribution.** Follow the [release runbook](releases.md) on a clean candidate to verify checksums, reproducibility and an extracted-source build. Record fresh-install and preservation evidence before claiming support for those workflows.
5. **Approve publication separately.** Confirm the candidate, version, release notes, support statements and completed gates before a maintainer authorizes changing visibility or publishing a tag or release. Until then, keep the repository private.

## Prepared foundation

- [x] Contributor README, architecture guide, example catalog, contribution guidance and issue/PR forms.
- [x] Canonical module path, pinned Go version, read-only bootstrap preflight, and SHA-256 checks for the Go archive, Bench tracing source and Bench license. The default Python packages are version-pinned without artifact hashes; an optional wheel hash lock has same-host evidence and explicitly bounded prerequisites in the [dependency record](dependencies.md).
- [x] Linux/macOS CI with pinned actions, read-only credentials, race/vet/build checks and dependency update configuration.
- [ ] Before publication, confirm maintainer ownership, protected branches, required checks and an appropriate review process.
- [x] Existing MIT license, retained notices and a version/hash inventory for all five declared Go dependencies. CI checks exact notices against the module cache and refuses unreviewed linked modules.
- [x] Experimental version policy, source-only packaging, deterministic archive/checksums and manifest containing exact commit/tree and dependency pin hashes.
- Before release, verify that the configured baseline is present in the selected repository and run the generated-state rehearsal for the exact candidate. For the first root, the self-rehearsal exercises only generated fixtures; it does not establish compatibility with a prior version or private deployment, general upgrade or downgrade compatibility, or behavior with external profiles. A rehearsal from a separate source line does not certify the selected repository.
- [x] Known limitations and [remaining feature requests](feature-requests/README.md), including packaging and real-platform acceptance in [feature request 17](feature-requests/17-release-readiness.md).

## Candidate and publication gates

| Gate | Current evidence or remaining action |
|---|---|
| Source/history privacy | Review the source snapshot and any history selected for publication for secrets, device details and private operational or security configuration. An automated scan is not a comprehensive privacy audit. |
| Exact-candidate CI | Verify Linux and macOS checks for the exact selected commit in the selected repository. A generated-state rehearsal passed on Linux and Intel macOS in a previous separate source line, but that run does not certify another repository or candidate. Configured, canceled or skipped checks are not passes. Record applicable controlled and real-host evidence separately. |
| Private security channel | **TODO:** Establish and exercise a private vulnerability-reporting route before public release. See [SECURITY.md](../SECURITY.md). |
| Ownership and terms | All Toolify source code and examples in this candidate use the existing MIT license, subject to third-party terms. Review ownership rights and third-party notices before public distribution. Any future commercial component boundaries or terms are optional and outside this candidate's scope; no new contribution or commercial terms are implied. |
| Installation and preservation | An earlier generated-state probe found that an older coordinator can remove newer policy fields when it opens candidate-modified state; retain this historical downgrade warning and use an untouched pre-upgrade backup restored to a new directory. A generated-state rehearsal passed in a previous separate source line, but it does not establish compatibility in another repository. A first-source self-rehearsal cannot establish compatibility with a prior version or private deployment; general downgrade compatibility is not certified. Fresh-machine Cua provisioning, real profiles and provider authentication remain unverified. |
| Clean source candidate | `scripts/prepare_release.py` refuses dirty source, tracked private paths and unsupported archive entries. It excludes ignored state/caches and stages only committed source. The source root must equal the Git repository top-level; nested or extracted sources are refused. This check does not prove history isolation: review the independent repository and its objects separately. CI is configured to check byte-for-byte repeatability, but its results must be verified for the selected candidate. A release operator must also build the extracted exact candidate and retain its sanitized evidence. |
| Version/support commitments | [Release policy](releases.md) is experimental, source-only and has no stable-support SLA. The [capability matrix](support.md) retains measured limits, including unsupported Windows and unfinished production authentication. No binary support promise follows from a source build. |
| Publication authorization | **Not granted.** Keep the repository private, do not create a release tag and do not publish a GitHub release. Recheck all gates and obtain explicit authorization if the owner later requests publication. |

## Reproduction and evidence

Run `make check`, `make release-check` and the source staging commands in the [release runbook](releases.md). The baseline is explicit; generated-state tests never use live state or launch a Cua/browser/device runtime. CI logs identify the candidate and host. Private local reports remain under ignored `outputs/`; only sanitized outcomes belong in an issue or release record.

A passing repository check is not an independent security audit, full installation certification or completed product requirement. Do not close a broad feature request because one release-preparation slice passed.
