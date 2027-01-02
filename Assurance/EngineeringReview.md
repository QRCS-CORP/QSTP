# QSTP engineering review

**QPA-QSTP-01 and QPA-QSTP-02 · Distribution review closed 25 December 2026**

The public edition provides the native tunneling library and its regression runner. The client checks a provisioned server identity before exchanging encrypted records. This review asked whether the published code, build instructions and test inputs matched what the three platform jobs exercised.

Each platform built the runner and passed one CTest target covering native credentials, transport and provisioning. The three analysis jobs completed their uploads. Their product findings still require review. The [later assurance decision](README.md#qualification-decision) records the broader 30 December assessment.

## Integrated native qualification

| Qualification | Result | Evidence |
|---|---|---|
| Native test runner, Linux, Windows and macOS | 3/3 jobs passed; 3/3 CTest targets passed | [Build 51724616902](https://github.com/QRCS-CORP/QSTP/actions/runs/51724616902) |
| CodeQL workflow, Linux, Windows and macOS | 3/3 analyses completed successfully | [CodeQL 51724616880](https://github.com/QRCS-CORP/QSTP/actions/runs/51724616880) |

Both workflows tested revision `24ce17aa851cebe7440c6af9d9c58a855c9234a1` with QSC pinned to `1a84e4d21b39bca680b08a7ce67c4ed185c7426b`. The previously reviewed revision `99bc2d7cca3d795b75705dd3b78f11e15aa8f6b9` added supplemental assurance workflow files only. The closure parent `de2ce09667c1b4a87b400d9efd9f1ef32eb5cb33` added or revised documentation and qualification records. The executed source, selected native tests, CMake configuration and Build/CodeQL workflows remain unchanged.

The native smoke jobs use native credentials and do not supply external PKI fixtures. CodeQL completion records the execution and upload of analysis; findings are assessed separately.

## Distribution reconciliation

The public distribution retains the native library and regression harness under its [evaluation license](../License.txt). The distribution review removed an unused test source and two generated Visual Studio settings files. It added an ignore rule and corrected a documentation reference in the test project and its filters. These edits left all compiled inputs, executed tests, CMake settings and license terms unchanged.

## Disposition

The owner closed this distribution review on the existing evidence. The [maintenance review](SourceReview.md#maintenance-verification) records the later source changes and the separate Ubuntu and Windows checks. The [results catalogue](Results/README.md#platform-records) distinguishes successful CodeQL uploads from review of product findings. Full qualification and release approval remain separate decisions.
