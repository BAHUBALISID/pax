"""Python SDK for PAX sharing the unified native C++20/C ABI core engine."""

from __future__ import annotations

import ctypes
import json
from dataclasses import dataclass
from typing import Dict, Optional, Sequence, Tuple, Union

from ._native import load_libpax


class PaxError(RuntimeError):
    def __init__(self, status_code: int, message: str):
        super().__init__(f"PAX error ({status_code}): {message}")
        self.status_code = status_code


@dataclass
class Response:
    status_code: int
    http_status: int
    effective_url: str
    http_version: str
    headers: list[Tuple[str, str]]
    body: bytes
    error_message: str
    timing_us: Dict[str, int]
    execution_graph: dict
    diagnostics: dict

    @property
    def ok(self) -> bool:
        return self.status_code == 0

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def json(self):
        return json.loads(self.text)


class Client:
    """High-level PAX Python Client backed 1:1 by libpax C ABI."""

    def __init__(self, lib_path: Optional[str] = None):
        self._lib = load_libpax(lib_path)
        self._engine = self._lib.pax_engine_create()
        if not self._engine:
            raise RuntimeError("Failed to initialize native PAX engine")

    def close(self) -> None:
        if getattr(self, "_engine", None):
            self._lib.pax_engine_destroy(self._engine)
            self._engine = None

    def __enter__(self) -> "Client":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def __del__(self) -> None:
        self.close()

    def capabilities(self) -> dict:
        raw = self._lib.pax_engine_capabilities_json(self._engine)
        return json.loads(raw.decode("utf-8"))

    def metrics(self) -> dict:
        raw = self._lib.pax_engine_metrics_json(self._engine)
        return json.loads(raw.decode("utf-8"))

    def _build_native_request(
        self,
        url: str,
        method: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
        data: Optional[Union[bytes, str]] = None,
        follow_redirects: bool = False,
        max_redirects: int = 50,
        insecure_tls: bool = False,
        connect_timeout_ms: int = 0,
        timeout_ms: int = 0,
        retries: Optional[int] = None,
        proxy: Optional[str] = None,
    ) -> int:
        req_handle = self._lib.pax_request_create(url.encode("utf-8"))
        if not req_handle:
            raise MemoryError("Failed to allocate native pax_request_t")
        try:
            if method:
                rc = self._lib.pax_request_set_method(req_handle, method.encode("utf-8"))
                if rc != 0:
                    raise PaxError(rc, "Invalid HTTP method")
            if headers:
                for k, v in headers.items():
                    rc = self._lib.pax_request_add_header(
                        req_handle, k.encode("utf-8"), v.encode("utf-8")
                    )
                    if rc != 0:
                        raise PaxError(rc, f"Invalid header: {k}")
            if data is not None:
                payload = data.encode("utf-8") if isinstance(data, str) else data
                buf = (ctypes.c_uint8 * len(payload)).from_buffer_copy(payload) if payload else None
                rc = self._lib.pax_request_set_body(req_handle, buf, len(payload))
                if rc != 0:
                    raise PaxError(rc, "Failed setting request body")
            self._lib.pax_request_set_follow_redirects(
                req_handle, 1 if follow_redirects else 0, max_redirects
            )
            self._lib.pax_request_set_insecure_tls(req_handle, 1 if insecure_tls else 0)
            self._lib.pax_request_set_timeouts_ms(req_handle, connect_timeout_ms, timeout_ms)
            if retries is not None:
                self._lib.pax_request_set_retry(req_handle, retries)
            if proxy:
                self._lib.pax_request_set_proxy(req_handle, proxy.encode("utf-8"))
            return req_handle
        except Exception:
            self._lib.pax_request_destroy(req_handle)
            raise

    def _read_native_response(self, res_handle: int) -> Response:
        try:
            status_code = int(self._lib.pax_response_status(res_handle))
            http_status = int(self._lib.pax_response_http_code(res_handle))
            eff_url = (self._lib.pax_response_effective_url(res_handle) or b"").decode("utf-8")
            http_ver = (self._lib.pax_response_http_version(res_handle) or b"").decode("utf-8")
            err_msg = (self._lib.pax_response_error_message(res_handle) or b"").decode("utf-8")

            body_len = ctypes.c_size_t(0)
            body_ptr = self._lib.pax_response_body(res_handle, ctypes.byref(body_len))
            body = ctypes.string_at(body_ptr, body_len.value) if (body_ptr and body_len.value) else b""

            hdr_count = int(self._lib.pax_response_header_count(res_handle))
            headers: list[Tuple[str, str]] = []
            for idx in range(hdr_count):
                hn = (self._lib.pax_response_header_name(res_handle, idx) or b"").decode("utf-8")
                hv = (self._lib.pax_response_header_value(res_handle, idx) or b"").decode("utf-8")
                headers.append((hn, hv))

            t = self._lib.pax_response_timing(res_handle)
            timing_us = {
                "dns_us": int(t.dns_us),
                "connect_us": int(t.connect_us),
                "tls_us": int(t.tls_us),
                "ttfb_us": int(t.ttfb_us),
                "total_us": int(t.total_us),
            }
            graph = json.loads(
                (self._lib.pax_response_execution_graph_json(res_handle) or b"{}").decode("utf-8")
            )
            diag = json.loads(
                (self._lib.pax_response_diagnostics_json(res_handle) or b"{}").decode("utf-8")
            )
            return Response(
                status_code=status_code,
                http_status=http_status,
                effective_url=eff_url,
                http_version=http_ver,
                headers=headers,
                body=body,
                error_message=err_msg,
                timing_us=timing_us,
                execution_graph=graph,
                diagnostics=diag,
            )
        finally:
            self._lib.pax_response_destroy(res_handle)

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        data: Optional[Union[bytes, str]] = None,
        json_body: Optional[object] = None,
        follow_redirects: bool = False,
        max_redirects: int = 50,
        insecure_tls: bool = False,
        connect_timeout_ms: int = 0,
        timeout_ms: int = 0,
        retries: Optional[int] = None,
        proxy: Optional[str] = None,
    ) -> Response:
        merged_headers = dict(headers or {})
        payload = data
        if json_body is not None:
            payload = json.dumps(json_body)
            if not any(k.lower() == "content-type" for k in merged_headers):
                merged_headers["Content-Type"] = "application/json"

        req_handle = self._build_native_request(
            url,
            method=method,
            headers=merged_headers,
            data=payload,
            follow_redirects=follow_redirects,
            max_redirects=max_redirects,
            insecure_tls=insecure_tls,
            connect_timeout_ms=connect_timeout_ms,
            timeout_ms=timeout_ms,
            retries=retries,
            proxy=proxy,
        )
        res_handle = ctypes.c_void_p(None)
        try:
            self._lib.pax_execute(self._engine, req_handle, ctypes.byref(res_handle))
            if not res_handle.value:
                raise RuntimeError("Native pax_execute returned null response")
            return self._read_native_response(res_handle.value)
        finally:
            self._lib.pax_request_destroy(req_handle)

    def get(self, url: str, **kwargs) -> Response:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs) -> Response:
        return self.request("POST", url, **kwargs)

    def execute_batch(
        self,
        urls: Sequence[str],
        *,
        max_concurrency: int = 20,
        method: str = "GET",
    ) -> list[Response]:
        n = len(urls)
        if n == 0:
            return []
        req_handles = [self._build_native_request(u, method=method) for u in urls]
        req_arr = (ctypes.c_void_p * n)(*req_handles)
        res_arr = (ctypes.c_void_p * n)()
        try:
            self._lib.pax_execute_batch(self._engine, req_arr, n, max_concurrency, res_arr)
            return [self._read_native_response(res_arr[i]) for i in range(n) if res_arr[i]]
        finally:
            for rh in req_handles:
                self._lib.pax_request_destroy(rh)


__all__ = ["Client", "Response", "PaxError"]
