"""Native C ABI loader for libpax shared library."""

from __future__ import annotations

import ctypes
import os
from pathlib import Path
from typing import Optional


class PaxTiming(ctypes.Structure):
    _fields_ = [
        ("dns_us", ctypes.c_int64),
        ("connect_us", ctypes.c_int64),
        ("tls_us", ctypes.c_int64),
        ("ttfb_us", ctypes.c_int64),
        ("total_us", ctypes.c_int64),
    ]


def _default_lib_names() -> list[str]:
    if os.name == "nt":
        return ["libpax.dll", "pax.dll"]
    if os.uname().sysname == "Darwin":
        return ["libpax.dylib"]
    return ["libpax.so"]


def find_library_path(explicit_path: Optional[str] = None) -> str:
    candidates: list[Path] = []
    if explicit_path:
        candidates.append(Path(explicit_path))
    env_path = os.environ.get("PAX_LIB_PATH")
    if env_path:
        candidates.append(Path(env_path))

    repo_root = Path(__file__).resolve().parents[3]
    for build_dir in ("build", "build-asan", "build-release", "out"):
        for lib_name in _default_lib_names():
            candidates.append(repo_root / build_dir / lib_name)

    for cand in candidates:
        if cand.is_file():
            return str(cand)

    raise FileNotFoundError(
        "Unable to locate PAX shared library (libpax). Build with CMake or set PAX_LIB_PATH."
    )


def load_libpax(explicit_path: Optional[str] = None) -> ctypes.CDLL:
    lib_path = find_library_path(explicit_path)
    if os.name == "nt" and hasattr(os, "add_dll_directory"):
        os.add_dll_directory(str(Path(lib_path).parent))
        for entry in os.environ.get("PAX_DLL_DIRS", "").split(os.pathsep):
            if entry and Path(entry).is_dir():
                os.add_dll_directory(entry)
        for entry in os.environ.get("PATH", "").split(os.pathsep):
            if entry and (Path(entry) / "libcurl-4.dll").is_file():
                os.add_dll_directory(entry)
    lib = ctypes.CDLL(lib_path)

    c_void_p = ctypes.c_void_p
    c_char_p = ctypes.c_char_p
    c_int = ctypes.c_int
    c_long = ctypes.c_long
    c_size_t = ctypes.c_size_t
    c_int64 = ctypes.c_int64

    lib.pax_version_string.argtypes = []
    lib.pax_version_string.restype = c_char_p
    lib.pax_abi_version.argtypes = []
    lib.pax_abi_version.restype = c_int

    lib.pax_engine_create.argtypes = []
    lib.pax_engine_create.restype = c_void_p
    lib.pax_engine_destroy.argtypes = [c_void_p]
    lib.pax_engine_destroy.restype = None
    lib.pax_engine_capabilities_json.argtypes = [c_void_p]
    lib.pax_engine_capabilities_json.restype = c_char_p
    lib.pax_engine_metrics_json.argtypes = [c_void_p]
    lib.pax_engine_metrics_json.restype = c_char_p
    lib.pax_engine_load_plugin.argtypes = [c_void_p, c_char_p]
    lib.pax_engine_load_plugin.restype = c_int

    lib.pax_request_create.argtypes = [c_char_p]
    lib.pax_request_create.restype = c_void_p
    lib.pax_request_destroy.argtypes = [c_void_p]
    lib.pax_request_destroy.restype = None
    lib.pax_request_set_method.argtypes = [c_void_p, c_char_p]
    lib.pax_request_set_method.restype = c_int
    lib.pax_request_add_header.argtypes = [c_void_p, c_char_p, c_char_p]
    lib.pax_request_add_header.restype = c_int
    lib.pax_request_set_body.argtypes = [c_void_p, c_void_p, c_size_t]
    lib.pax_request_set_body.restype = c_int
    lib.pax_request_set_follow_redirects.argtypes = [c_void_p, c_int, c_int]
    lib.pax_request_set_follow_redirects.restype = None
    lib.pax_request_set_insecure_tls.argtypes = [c_void_p, c_int]
    lib.pax_request_set_insecure_tls.restype = None
    lib.pax_request_set_timeouts_ms.argtypes = [c_void_p, c_int64, c_int64]
    lib.pax_request_set_timeouts_ms.restype = None
    lib.pax_request_set_retry.argtypes = [c_void_p, c_int]
    lib.pax_request_set_retry.restype = None
    lib.pax_request_set_proxy.argtypes = [c_void_p, c_char_p]
    lib.pax_request_set_proxy.restype = None

    lib.pax_execute.argtypes = [c_void_p, c_void_p, ctypes.POINTER(c_void_p)]
    lib.pax_execute.restype = c_int
    lib.pax_execute_batch.argtypes = [
        c_void_p,
        ctypes.POINTER(c_void_p),
        c_size_t,
        c_size_t,
        ctypes.POINTER(c_void_p),
    ]
    lib.pax_execute_batch.restype = c_int

    lib.pax_response_destroy.argtypes = [c_void_p]
    lib.pax_response_destroy.restype = None
    lib.pax_response_status.argtypes = [c_void_p]
    lib.pax_response_status.restype = c_int
    lib.pax_response_http_code.argtypes = [c_void_p]
    lib.pax_response_http_code.restype = c_long
    lib.pax_response_effective_url.argtypes = [c_void_p]
    lib.pax_response_effective_url.restype = c_char_p
    lib.pax_response_http_version.argtypes = [c_void_p]
    lib.pax_response_http_version.restype = c_char_p
    lib.pax_response_body.argtypes = [c_void_p, ctypes.POINTER(c_size_t)]
    lib.pax_response_body.restype = ctypes.POINTER(ctypes.c_uint8)
    lib.pax_response_error_message.argtypes = [c_void_p]
    lib.pax_response_error_message.restype = c_char_p
    lib.pax_response_header_count.argtypes = [c_void_p]
    lib.pax_response_header_count.restype = c_size_t
    lib.pax_response_header_name.argtypes = [c_void_p, c_size_t]
    lib.pax_response_header_name.restype = c_char_p
    lib.pax_response_header_value.argtypes = [c_void_p, c_size_t]
    lib.pax_response_header_value.restype = c_char_p
    lib.pax_response_timing.argtypes = [c_void_p]
    lib.pax_response_timing.restype = PaxTiming
    lib.pax_response_execution_graph_json.argtypes = [c_void_p]
    lib.pax_response_execution_graph_json.restype = c_char_p
    lib.pax_response_diagnostics_json.argtypes = [c_void_p]
    lib.pax_response_diagnostics_json.restype = c_char_p
    lib.pax_response_json_summary.argtypes = [c_void_p]
    lib.pax_response_json_summary.restype = c_char_p

    return lib
