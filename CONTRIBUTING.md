# Contributing to PAX

Thank you for helping build **PAX (Smart Optimized Networking)**! Every change must uphold correctness, transparency, security, and maintainability.

---

## 1. Development Prerequisites

- **C++ Compiler:** C++20/23 compatible compiler (GCC >= 11, Clang >= 14, or MSVC 2022 / MinGW-w64 UCRT64/Clang64)
- **Build System:** CMake >= 3.22 + Ninja (recommended) or Make
- **Core Dependencies:** `libcurl` (development headers + library), `OpenSSL` (or platform TLS backend via libcurl), `zlib`
- **Tests:** GoogleTest (`GTest::gtest`, `GTest::gtest_main`) — detected from system packages or fetched cleanly via CMake when enabled

### Building & Testing

```bash
# Configure (Debug + Tests)
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug -DPAX_BUILD_TESTS=ON

# Compile
cmake --build build

# Run full GoogleTest suite via CTest
ctest --test-dir build --output-on-failure
```

### Sanitizer Builds (Linux / Clang64 / CI)

```bash
cmake -B build-asan -G Ninja \
  -DCMAKE_BUILD_TYPE=Debug \
  -DPAX_BUILD_TESTS=ON \
  -DPAX_ENABLE_SANITIZERS=ON
cmake --build build-asan
ctest --test-dir build-asan --output-on-failure
```

---

## 2. Engineering Rules

1. **No Fake Implementations:** Never add stubbed flags or no-op handlers that report success. Unsupported flags must return an explicit error and remain `UNSUPPORTED` in [`COMPATIBILITY.md`](COMPATIBILITY.md).
2. **Keep Core Engine Unified:** All networking behavior belongs inside `src/core/` and `src/transport/` so CLI, C ABI, C++, Python, and Node.js stay synchronized.
3. **Zero Unredacted Secrets:** Any debug, trace, error, or log helper must pass credentials and headers through `pax::security::redact_*` helpers.
4. **Tests Required for Every Change:**
   - Unit tests for logic/parsers/policies.
   - Loopback integration tests for transport, redirects, headers, TLS/failures, or CLI flags.
   - Explicit failure-case tests verifying invalid inputs, timeouts, and security rejections.
5. **Update Documentation Together:** Whenever a feature changes status, update [`COMPATIBILITY.md`](COMPATIBILITY.md) and relevant CLI help text in the same commit.

---

## 3. Code Style

- Follow modern C++20/23 (`std::string_view`, `std::span`, RAII handles, `[[nodiscard]]`, `enum class`, explicit `Result<T>` errors without throwing across C ABI).
- Avoid macros outside platform/ABI export headers (`PAX_API`).
- Keep functions focused, shallow, and documented with concise docstrings on public headers (`include/pax/`).
- Format consistently using `.clang-format` / project conventions before committing.
