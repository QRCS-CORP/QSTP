# Public native test inventory

The canonical test sources remain in [Source/Tests](../../Source/Tests/). Do not duplicate test implementations in Assurance.

| Source | Purpose / entry point |
|---|---|
| `qstptest.c`, `qstptest.h` | Native qualification runner |
| `error_test.c` | Error/status handling |
| `transport_test.c` | Native transport regression |
| `provisioning_test.c` | Certificate provisioning |
| `pki_test.c` | External PKI qualification |
| `test_logger.c` | Test logger implementation |

The root [CMakeLists.txt](../../CMakeLists.txt) registers `qstp_native_smoke`. It also supports optional ML-DSA and SLH-DSA fixture-backed targets. The inspected Build workflow invokes CTest without fixture arguments. See the [Build workflow](../../.github/workflows/build.yml) for the recorded configuration. Run on a matching QSC build and preserve the actual exit status and scope.

`fault_test.c` exists in the inspected public tree but includes the absent Enterprise SDK header. It is not a public CMake target. Remove it from the public distribution during the source update; retain the Enterprise test in its canonical project. Do not count it as a public executed test.
