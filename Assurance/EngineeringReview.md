# QSTP engineering review

Campaign: QPA-QSTP-01 / QPA-QSTP-02. Review closed: 2026-12-25.

## Integrated native qualification

| Qualification | Result | Evidence |
|---|---|---|
| Native test runner, Linux, Windows and macOS | 3/3 jobs passed; 3/3 CTest targets passed | [Build 51724616902](https://github.com/QRCS-CORP/QSTP/actions/runs/51724616902) |
| CodeQL workflow, Linux, Windows and macOS | 3/3 analyses completed successfully | [CodeQL 51724616880](https://github.com/QRCS-CORP/QSTP/actions/runs/51724616880) |

Both workflows tested revision `24ce17aa851cebe7440c6af9d9c58a855c9234a1` with QSC pinned to `1a84e4d21b39bca680b08a7ce67c4ed185c7426b`. The previously reviewed revision `99bc2d7cca3d795b75705dd3b78f11e15aa8f6b9` added supplemental assurance workflow files only. The closure parent `de2ce09667c1b4a87b400d9efd9f1ef32eb5cb33` added or revised documentation and qualification records. The executed source, selected native tests, CMake configuration and Build/CodeQL workflows remain unchanged.

The native smoke jobs use native credentials and do not supply external PKI fixtures. CodeQL completion records the execution and upload of analysis; findings are assessed separately.

## Distribution reconciliation

The public distribution contains the native protocol implementation and its regression harness under the repository evaluation license. QPA-QSTP-02 removes one unused test source and two generated Visual Studio user settings files, adds an ignore policy for local generated artifacts, and corrects the non-build documentation reference in the test project and filters. No compiled source, executed test, CMake configuration or license changes are required. All retained native compilation inputs are unchanged.

## Disposition

Engineering review closed on the repository owner's authorized existing verified evidence. No repeated native or CodeQL run is required for these distribution and documentation changes. Supplemental protocol assurance is tracked in its separate campaign.
