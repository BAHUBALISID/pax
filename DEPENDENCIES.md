# Dependency and License Inventory (`DEPENDENCIES.md`)

PAX selects battle-tested open-source components with permissive licenses compatible with the MIT License. All runtime dependencies are verified via [`COMPATIBILITY.md`](COMPATIBILITY.md) and capability discovery at build/runtime.

---

## 1. Build & Core Runtime Dependencies

| Component | Role | Minimum Version | License (SPDX) | Required? | Notes |
|-----------|------|-----------------|----------------|-----------|-------|
| **C++20/23 Standard Library** | Core data structures, threading, filesystem, chrono | C++20 | Compiler runtime (`GPL-3.0-with-GCC-exception` / `Apache-2.0 WITH LLVM-exception`) | Yes | Standard language runtime |
| **libcurl** | Initial `ITransportBackend` (`easy`, `multi`, `share`) | >= 7.81 (prefer >= 8.0) | `curl` (MIT/X derivative) | Yes (for `LibcurlBackend`) | Supports HTTP/1.1, HTTP/2 (`nghttp2`), HTTP/3 (`nghttp3`/`quiche` when enabled), proxies, cookies, FTP/Mail/MQTT/WS |
| **OpenSSL** (or system TLS via libcurl) | TLS 1.2 / 1.3 handshake, cert chain inspection, local test certs | >= 1.1.1 / 3.0 | `Apache-2.0` (3.x) / `OpenSSL` (1.1.1) | Optional direct / via `libcurl` | Used by `libcurl` TLS backend and TLS diagnostic inspection |
| **zlib** | `gzip` / `deflate` stream compression | >= 1.2.11 | `Zlib` | Optional / via `libcurl` | Standard HTTP compression |
| **nghttp2** | HTTP/2 framing & ALPN multiplexing | >= 1.40 | `MIT` | Optional / via `libcurl` | Enables H2 multiplexing over pooled TCP |
| **zstd** | Zstandard HTTP Content-Encoding | >= 1.5 | `BSD-3-Clause` | Optional / via `libcurl` | Negotiated when present |
| **brotli** | Brotli HTTP Content-Encoding | >= 1.0.9 | `MIT` | Optional / via `libcurl` | Negotiated when present |
| **nghttp3 / ngtcp2** | HTTP/3 over QUIC | >= 1.0 | `MIT` | Optional | Probed dynamically; disabled cleanly when absent |
| **libssh2** | SFTP / SCP transport inside `libcurl` | >= 1.10 | `BSD-3-Clause` | Optional | Probed dynamically |

---

## 2. Build, Test & Language Binding Dependencies

| Component | Role | License (SPDX) | Required? | Notes |
|-----------|------|----------------|-----------|-------|
| **CMake** | Cross-platform build orchestration | `BSD-3-Clause` | Build only | >= 3.22 |
| **Ninja** | Fast parallel build generator | `Apache-2.0` | Build recommended | Optional generator |
| **GoogleTest (`gtest`)** | C++ unit, integration & loopback test framework | `BSD-3-Clause` | Test builds only | Used when `-DPAX_BUILD_TESTS=ON` |
| **Python 3 (`ctypes`)** | Python SDK shared-core binding (`bindings/python`) | `PSF-2.0` | Binding only | Zero third-party Python runtime deps (`stdlib ctypes`) |
| **Node.js (>= 18 / 20+)** | Node.js SDK binding (`bindings/node`) | `MIT` | Binding only | Zero mandatory npm deps for core C-ABI wrapper / N-API addon |

---

## 3. System Package Installation Recipes

### Windows (MSYS2 UCRT64 / Clang64)
```bash
pacman -S mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-cmake mingw-w64-ucrt-x86_64-ninja \
          mingw-w64-ucrt-x86_64-curl mingw-w64-ucrt-x86_64-openssl mingw-w64-ucrt-x86_64-gtest
```

### Ubuntu / Debian
```bash
sudo apt-get install -y build-essential cmake ninja-build pkg-config libcurl4-openssl-dev libssl-dev zlib1g-dev libgtest-dev
```

### macOS (Homebrew)
```bash
brew install cmake ninja pkg-config curl openssl googletest
```

---

## 4. License Compatibility Check

- **PAX License:** MIT License (`LICENSE`).
- All runtime, optional, and test dependencies (`curl`, `MIT`, `Zlib`, `BSD-3-Clause`, `Apache-2.0`, `PSF-2.0`) are permissive and compatible with MIT redistribution and downstream static/dynamic linking.
- Any future contributor proposing a dependency **must** add its version, purpose, and SPDX license here before opening a PR.
