# Dependency source assurance

This project uses cargo-vet **0.10.3**, exact registry checksums, immutable upstream audit snapshots, and a project-specific policy guard for every Cargo workspace. There are **zero exemptions** and no publisher/wildcard trust. Strict checks fail until the required audits are recorded.

**交付政策（2026-12-01）**　PR 和 push 继续执行冻结的增量审计，按包名、版本和准则报告新增缺口。正式发布执行冻结的全量审计并保存报告。只有缺少源码审计记录时，交付流程可以继续。审计违规、策略违规及检查执行失败仍会阻断流程。定期和手动触发的全量审计继续使用严格模式。

The delta check runs frozen cargo-vet against a temporary detached checkout of the exact base commit and the current checkout. A base scan error fails the check. Cargo-vet evaluates coverage from the checked-in audit stores and their pinned imports. The comparison uses the scanned results, and `audit-debt.json` serves only as an inventory of missing reviews.

## Scope and current debt

| Workspace | Required criteria | Registry versions | Missing required audits |
| --- | --- | ---: | ---: |
| root (`Cargo.toml`) | safe-to-deploy; dev-only safe-to-run | 191 | 183 |
| fuzz | safe-to-run | 163 | 136 |
| ci/gfw-lab | safe-to-run | 47 | 35 |
| verification/concurrency | safe-to-run, both optional backends | 69 | 60 |
| verification/sanitizers | std-only, unpublished fixture | 0 | 0 |

Counts are a 2026-11-05 snapshot, not a claim about future revisions. The emitted report is authoritative for a given checkout and contains exact package versions, missing criteria, lock digests, and the raw cargo-vet result. The sanitizer exclusion is checked against both its manifest and lock; adding any third-party or path dependency fails inventory validation.

## Run locally

```sh
cargo install --locked --version 0.10.3 cargo-vet
python3 scripts/security/dependencies.py policy
python3 .github/scripts/test_dependency_policy.py
python3 scripts/security/dependencies.py check --report target/security/dependency-report.json
```

The last command fetches Cargo sources with `--locked`, then runs cargo-vet with `--locked --frozen --no-minimize-exemptions --no-registry-suggestions` for all four graphs. It writes results after each workspace and checks the final manifests, Cargo locks, and audit stores against their original bytes. Use `--vet-bin PATH` to select an installed tool outside PATH or `--base <40-character SHA>` for comparison with the base commit's import trust configuration.

`check` and `check-delta --base <40-character SHA>` are strict by default. The former checks all required audits, and the latter checks for newly missing audits. The PR and push job opts in to `check-delta --allow-missing-audits`. The tagged release job opts in to `check --allow-missing-audits` and uploads its JSON report. Missing reviews keep `passed` false and retain their exact missing criteria. The separate `gate_passed` field records the delivery decision.

Both delivery commands block on audit violations, failed fetches, malformed results, changed protected files, or failed policy checks. A coverage gap for a package with an explicit negative audit record also blocks in delivery mode. This check matches by package name so the recorded version range can be reviewed explicitly.

cargo-deny separately checks advisories, source restrictions, licenses, and duplicate versions across all four graphs and all features. Existing advisory exceptions remain scoped to previously documented unmaintained crates. NCSA is allowed for libfuzzer-sys's bundled LLVM fuzzer, and first-party license metadata matches the repository's existing PolyForm license.

## Imported evidence and local work

Google snapshot: `8cec794c38751495cf7a6c083220c207af1303d6`. Mozilla snapshot: `4716047f88d72d0685224af330bf21d0c2435b69`. URLs in every config use these full commit IDs. Selected full/delta audit records are preserved in each `imports.lock`, with their original reviewer attribution and notes. The guard pins the resulting lock bytes and, with `--base`, compares them byte-for-byte with the base store; updating the current digest alongside a replacement snapshot cannot bypass that comparison. Snapshot migrations require separate security policy review. These are inherited review statements, not reviews performed by this implementation team.

Root imports Google only, with no `imports.exclude` setting. Mozilla is deliberately absent from the root trust set because its `unicode-xid` publisher wildcard would apply there; cargo-vet 0.10.3 exclusions remove full audits but cannot remove wildcard audits. Fuzz and lab exclude the `unicode-xid` full audits; concurrency has no exclusion. All four committed import stores contain only selected full/delta records. The guard recursively rejects wildcard/publisher entries in the actual store, as well as criteria remapping, local criteria overrides, unknown registries, untracked workspace additions, policy lowering, and every exemption.

The local [untrusted 0.9.0 analysis](reviews/untrusted-0.9.0.md) is a bounded, explicitly AI-attributed compiled-source inspection. Its initial safe-to-run audit record was withdrawn pending independent human source review. The note grants no cargo-vet criteria and does not close either safe-to-run or safe-to-deploy gaps, review untrusted 0.7.1, or validate native crypto.

Root and fuzz additionally inherit three individually selected rustix statements:
[Vaultline's full 1.1.4 audit](https://github.com/bloopdex/vaultline/blob/bb98cf1eefa3ac33a5a045e5242746b24225ef07/supply-chain/audits.toml),
[Himmelblau's 1.1.4 to 1.1.5 delta](https://github.com/himmelblau-idm/himmelblau/blob/200969d274af233c2accc3ac7ef06d658ce7f9d3/supply-chain/audits.toml), and
[Merkur's 1.1.5 to 1.1.6 delta](https://github.com/merkur-sh/merkur/blob/009df98f029561b200d7808ce26c239495065a73/supply-chain/audits.toml).
The local records retain the named authors, immutable provenance, introduction
commits and summaries of the original notes. All three use the built-in
`safe-to-deploy` criterion without feature/platform exclusions or remapping;
the resulting chain also supplies `safe-to-run`. These are inherited public
statements, not audits performed by ParallaX. Vaultline's baseline notes are
generic, and account attribution does not establish review depth or a purely
human process. Acceptance of these exact statements is a source-trust judgment,
not evidence of a defect-free crate. No publisher trust, exemption, other crate,
future version or replacement import snapshot is accepted with them.

Root and fuzz also inherit four exact-version statements for the Fortress and
Absolute dependency graph. The [post-quantum dependency review](reviews/pq-profile-dependencies.md)
records their provenance and feature coverage, the source and vector checks,
and the versions still missing the required criteria.

## Completing the audit backlog

Use cargo-vet's inspect/diff/suggest commands in a review branch. Read the full new crate or the complete delta from an accepted prior version, including build scripts, procedural macros, native code, generated artifacts, dependencies and enabled features. Record the exact version/delta, reviewer identity, criteria, and substantive evidence in `audits.toml`; link a review note where needed. Run the frozen checker after every change. A successful test or vulnerability scan is not a source audit.

Refreshing imports requires deliberate review of both the pinned upstream commit and selected audit statements, regeneration outside CI, and an explicit update of the import-lock digests in the guard. Policy changes require maintainer review. Repository branch protection and reviewer independence are administrative controls outside this script.

References: [cargo-vet configuration](https://mozilla.github.io/cargo-vet/config.html), [criteria](https://mozilla.github.io/cargo-vet/built-in-criteria.html), [CI guidance](https://mozilla.github.io/cargo-vet/configuring-ci.html), [NCSA terms](https://spdx.org/licenses/NCSA.html).
