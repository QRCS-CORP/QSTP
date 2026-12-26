# QSTP engineering review

## Integrated native qualification

Review date: 2026-12-25. Reviewed source: `99bc2d7cca3d795b75705dd3b78f11e15aa8f6b9`.

| Qualification | Result | Evidence |
|---|---|---|
| Native test runner, Linux, Windows and macOS | 3/3 jobs passed | [Build 51724616902](https://github.com/QRCS-CORP/QSTP/actions/runs/51724616902) |
| CodeQL workflow, Linux, Windows and macOS | 3/3 jobs completed successfully | [CodeQL 51724616880](https://github.com/QRCS-CORP/QSTP/actions/runs/51724616880) |

Both workflows tested commit `24ce17aa851cebe7440c6af9d9c58a855c9234a1` with QSC pinned to `1a84e4d21b39bca680b08a7ce67c4ed185c7426b`. The reviewed revision differs from that commit only in three supplemental assurance workflow files. Native source, native tests, CMake and the Build/CodeQL workflows are identical.

The public repository contains the native protocol core and regression test project under the public research and evaluation license. The current CMake test entry point and the matching QSC revision are documented in the root README. No production source, test source, build configuration or license change was required by this review.

CodeQL workflow completion records execution and upload; findings require separate review. Supplemental protocol-security assurance is tracked in its dedicated campaign.
