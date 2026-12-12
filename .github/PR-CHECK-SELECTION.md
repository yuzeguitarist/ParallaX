# PR check selection

`ci-pr` shows the selected checks in **Select PR checks** and verifies their
results in **PR check selection**. The selector reads the Git diff from the
event's base commit to the merge commit actually checked out. Both merge
parents must match the event. Git supplies the complete NUL-delimited diff,
including submodules, without the file limit of GitHub workflow path filters.

Scoped decisions use the selector from the base commit and require the PR's
selector to be byte-for-byte identical. The initial rollout and policy edits
therefore get the full plan. A non-PR event, unavailable or inconsistent diff,
addition, deletion, rename, mode change, symlink, submodule, or unknown path
also gets the full plan.

## Audited change groups

Only modifications to regular tracked files can enter these groups. The
selector contains the precise path rules. The dependency policy still runs
for every PR, Gitleaks still has its independent PR trigger, and the lightweight
maintenance checks include the Wiki sidebar on PRs to `main` and `master`.
The table describes PRs to those two branches, with CodeQL on `main`.
On other bases, dependency assurance and the selected GFW lab retain coverage.

| Change group | Checks retained when this is the only change |
| --- | --- |
| Listed prose documents, flat DeepWiki pages, or raster logo artwork | Maintenance and repository-wide checks. These paths are outside the compiled inputs, release package contents, and modeled protocol inputs. |
| README, LICENSE, or NOTICE | Maintenance, repository-wide checks, and native package smoke tests. The release archives include these files. |
| Listed Rust integration test targets | The changed test binaries, including their serial ignored cases, plus normal and dudect-feature lint, the dudect runner's controls, source scans, and full runtime assurance and sanitizers. The simulator target uses its own job. |
| GFW lab Rust sources | All platform builds and network scenarios in the lab, the GFW simulator, capture provenance tests, and source scans. The lab is a separate crate. Its capture consumers are explicitly retained. |
| Rust sources or tests in the concurrency model crate | Source scans, assurance guards, and the complete std, Loom, and Shuttle scenarios. Those models import selected production sources through a one-way dependency. |
| Sanitizer canary Rust sources or `native.c` | Source scans and all ASan, TSan, and LSan runs, including their controls. These canaries are built in a separate crate and are inputs to the sanitizer workflow. |
| Production code, shared fixtures, release inputs, configuration or CI, and all other changes | Full managed checks, including all 74 Kani proofs on PRs to `main` or `master`. The independent specialized workflows also keep their existing PR triggers. |

When a complete diff contains production Rust modifications alongside only
the other audited groups, Semgrep can omit individual project guards whose
audited inputs are unchanged. The repository-wide project guard and the
general Semgrep scan still run. Unclassified files, malformed or oversized
source lists, and changes to guard scripts, rules, or configuration run all
project guards.

The dependency policy runs for every PR. Scoped changes leave Cargo manifests,
lockfiles, target discovery, Cargo configuration, and the committed audit
snapshots unchanged. Their base and tested merge therefore have identical
audit inputs, and CI can omit the Cargo Vet audit-debt comparison. The full
plan still recomputes both trees.

## Coverage argument and validation

For each recognized change, the audited group defines its required check set
and any required Cargo test targets. A PR's requirements are the union of those
sets. Full verification covers every set. An unknown change therefore forces
the full managed plan even if every other change has a narrower match.

The union rule is associative, commutative, and idempotent over the finite
groups. Any finite PR diff reduces to the group combination and the set of
selected target names. The calibration tests exhaust the group combinations
against an independent requirements table and exercise multiple different test
targets. Temporary Git histories cover merge-tree differences, more than 300
changed files, renames, file modes, submodules, malformed input, and fail-closed
fallbacks. The aggregate requires every selected job to succeed or have a
matching success recorded by the base policy.

## Successive pushes to one PR

The workflow cancels superseded PR runs. On a new revision targeting `main`
or `master`, the selector first computes the full requirements above. It then
looks for completed work in up to six earlier runs of the same PR on the
same head branch within 24 hours.
The [Git project](https://github.com/git/git/blob/master/.github/workflows/main.yml)
compares successful commits and trees. Here the comparison is per check, so a
cancelled run can still supply an already successful check.

The selector reads GitHub Actions job and step conclusions, verifies the PR
merge ref and both parents, and compares each earlier tested merge tree to
the current merge on the same base. It walks newest first. A skipped check
cannot renew a result. An interrupted attempt with no failed check allows
lookup to continue. A failed execution blocks older successes for those
inputs. The job summary links each reused check to its original run.
History errors, changed CI policy, or unclassified differences leave the
original requirements in place. Opening a PR, rerunning the whole workflow,
and manual dispatch bypass lookup.

- Content-only Rust edits in the listed source directories can reuse the
  Wiki conversion and sidebar step and the Cargo Vet audit-debt comparison.
- Audited prose and artwork, the formal README and coverage ledger, and
  top-level Python maintenance tests can preserve Rust results. The selector
  checks for literal input references, matches test targets and ignored-test
  ownership, and reuses fmt and Clippy together, tests, the simulator and
  each Kani shard independently. The aggregate checks the exact remaining
  shard list against the full inventory.
- Maintenance tests, dependency policy, release packaging, scans, sampled
  runtime checks and network scenarios retain their original selection.
  An empty Semgrep guard shard validates its inventory without installing
  Semgrep. The repository-wide scan still runs when selected.

The coverage argument applies to the audited input boundaries and presumes
the underlying test guarantees. Arbitrary Rust edits, shared fixtures, Cargo
configuration, and policy changes take the conservative path.
Changes that add a dependency on an audited path must also update this policy
and its calibration tests. After rollout, an unchanged workflow loads the
aggregate verifier from the base commit. Workflow edits run the full plan
and still require review, since GitHub runs the workflow definition from
the PR's test tree.
Miri, formal verification, ProVerif, and the other independent PR
workflows keep their own existing triggers. The separate PR fuzz smoke still
uses its existing target selector and budget.

## Manual runs

In GitHub Actions, dispatch `ci-pr` with `suite: all` for the full coordinated
verification, or choose `core`, `security`, or `protocol` for a complete group.
`protocol` includes Kani, Miri, the formal and ProVerif checks, all GFW lab
profiles, the network checks, the fuzz-build check, and smoke runs on every
mapped fuzz target. Specialized workflows that already offer individual manual
dispatch remain independently available. Repository-wide scanners that run
independently, such as Gitleaks, retain their own manual entries. The PR event
still supplies the PR's check result.
Manual `security` and `all` include the strict Cargo Vet audit, which fails
when the committed graph contains unaudited dependencies.
