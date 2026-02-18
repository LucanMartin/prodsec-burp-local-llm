# -*- coding: utf-8 -*-
# Atlas AI - Pure Python utilities (no Burp/Java). Testable under CPython.

import hashlib
import time
try:
    from collections import OrderedDict
except ImportError:
    OrderedDict = dict

# Fingerprint size for cache key (avoid hashing full request/response)
CACHE_FINGERPRINT_BYTES = 512


def make_cache_key(request_bytes, response_bytes, analysis_type, fingerprint=True):
    """Build a deterministic cache key for analysis results.
    If fingerprint=True, only first 512 bytes + length are used (fast).
    If fingerprint=False, full content is used (legacy behavior).
    """
    if fingerprint:
        req_part = (str(request_bytes[:CACHE_FINGERPRINT_BYTES]) + str(len(request_bytes))) if request_bytes else ""
        resp_part = (str(response_bytes[:CACHE_FINGERPRINT_BYTES]) + str(len(response_bytes))) if response_bytes else ""
        content = req_part + resp_part + analysis_type
    else:
        content = str(request_bytes) + str(response_bytes) + analysis_type
    return hashlib.sha256(content.encode('utf-8')).hexdigest()


class LRUCache(object):
    """Thread-unsafe LRU cache with max size. Caller must hold lock if shared."""
    def __init__(self, max_size=100):
        self._max_size = max_size
        self._cache = OrderedDict()

    def _move_to_end(self, key):
        if key in self._cache:
            val = self._cache.pop(key)
            self._cache[key] = val

    def get(self, key):
        if key not in self._cache:
            return None
        self._move_to_end(key)
        return self._cache[key]

    def set(self, key, value):
        if key in self._cache:
            self._cache.pop(key)
        self._cache[key] = value
        while len(self._cache) > self._max_size:
            self._cache.popitem(last=False)

    def clear(self):
        self._cache.clear()

    def __len__(self):
        return len(self._cache)


def finding_dedup_key(issue):
    """Return a hashable key for scanner finding deduplication: (url_str, issue_name)."""
    try:
        url = issue.getUrl()
        name = issue.getIssueName()
        return (str(url) if url else "", name if name else "")
    except Exception:
        return (None, None)


def build_http_analysis_text(request_info, response_info, request_bytes, response_bytes, bytes_to_str):
    """Build HTTP analysis string from request/response info. Uses list-join for O(n) performance."""
    parts = []
    if request_bytes and request_info:
        url = str(request_info.getUrl())
        method = request_info.getMethod()
        headers = request_info.getHeaders()
        parts.append("=== REQUEST ===")
        parts.append("URL: " + url)
        parts.append("Method: " + method)
        parts.append("")
        parts.append("Headers:")
        for i, header in enumerate(headers):
            if i == 0:
                continue
            parts.append(header)
            if i > 15:
                parts.append("[... more headers ...]")
                break
        body_offset = request_info.getBodyOffset()
        if body_offset < len(request_bytes):
            body = bytes_to_str(request_bytes[body_offset:])
            if len(body) > 3000:
                body = body[:3000] + "\n[TRUNCATED]"
            if body:
                parts.append("")
                parts.append("Body:")
                parts.append(body)
    if response_bytes and response_info:
        if parts:
            parts.append("")
        parts.append("=== RESPONSE ===")
        parts.append("Status: " + str(response_info.getStatusCode()))
        parts.append("")
        parts.append("Headers:")
        resp_headers = response_info.getHeaders()
        for i, header in enumerate(resp_headers):
            if i == 0:
                continue
            parts.append(header)
            if i > 15:
                parts.append("[... more headers ...]")
                break
        resp_body_offset = response_info.getBodyOffset()
        if resp_body_offset < len(response_bytes):
            resp_body = bytes_to_str(response_bytes[resp_body_offset:])
            if len(resp_body) > 3000:
                resp_body = resp_body[:3000] + "\n[TRUNCATED]"
            if resp_body:
                parts.append("")
                parts.append("Body:")
                parts.append(resp_body)
    return "\n".join(parts)


def format_analysis_result_text(ai_response, service, analysis_type, time_str=None):
    """Format analysis result header + body. service is duck-typed: getProtocol(), getHost(), getPort()."""
    url = "Unknown"
    if service:
        try:
            url = str(service.getProtocol()) + "://" + str(service.getHost())
            if service.getPort() not in [80, 443]:
                url += ":" + str(service.getPort())
        except Exception:
            pass
    if time_str is None:
        time_str = time.strftime("%Y-%m-%d %H:%M:%S")
    parts = [
        "ATLAS AI SECURITY ANALYSIS",
        "=" * 60,
        "Target: " + url,
        "Analysis Type: " + analysis_type.title(),
        "Time: " + time_str,
        "=" * 60,
        "",
        ai_response
    ]
    return "\n".join(parts)


try:
    from Queue import Queue
except ImportError:
    from queue import Queue
import threading


class WorkerPool(object):
    """Bounded worker pool that runs callables from a queue. For testing and extension use."""
    def __init__(self, num_workers=3, queue_maxsize=20):
        self._queue = Queue(maxsize=queue_maxsize)
        self._workers = []
        self._stop = threading.Event()
        for _ in range(num_workers):
            t = threading.Thread(target=self._worker_loop)
            t.daemon = True
            t.start()
            self._workers.append(t)

    def _worker_loop(self):
        while not self._stop.is_set():
            try:
                task = self._queue.get(timeout=0.2)
                if task is None:
                    break
                try:
                    task()
                except Exception:
                    pass
                self._queue.task_done()
            except Exception:
                pass

    def submit(self, callable_task):
        self._queue.put(callable_task)

    def shutdown(self):
        self._stop.set()
        for _ in self._workers:
            self._queue.put(None)


def build_issue_details_text(issue, bytes_to_str):
    """Build issue details string for prompts. issue is duck-typed with getIssueName, getUrl, getSeverity, getConfidence, getIssueDetail, getIssueBackground, getHttpMessages."""
    parts = []
    parts.append("Issue: " + (issue.getIssueName() if issue.getIssueName() else "Unknown"))
    parts.append("URL: " + (str(issue.getUrl()) if issue.getUrl() else "Unknown"))
    parts.append("Severity: " + (issue.getSeverity() if issue.getSeverity() else "Unknown"))
    parts.append("Confidence: " + (issue.getConfidence() if issue.getConfidence() else "Unknown"))
    parts.append("")
    if issue.getIssueDetail():
        parts.append("Scanner Details:")
        parts.append(issue.getIssueDetail())
        parts.append("")
    if issue.getIssueBackground():
        parts.append("Background:")
        parts.append(issue.getIssueBackground())
        parts.append("")
    try:
        messages = issue.getHttpMessages()
        if messages and len(messages) > 0:
            message = messages[0]
            try:
                request = message.getRequest()
                if request and len(request) > 0:
                    parts.append("Sample Request:")
                    request_bytes = request[:min(1000, len(request))]
                    parts.append(bytes_to_str(request_bytes))
                    if len(request) > 1000:
                        parts.append("[... truncated ...]")
                    parts.append("")
            except Exception:
                parts.append("Request: Error reading request data")
                parts.append("")
            try:
                response = message.getResponse()
                if response and len(response) > 0:
                    parts.append("Sample Response:")
                    response_bytes = response[:min(1000, len(response))]
                    parts.append(bytes_to_str(response_bytes))
                    if len(response) > 1000:
                        parts.append("[... truncated ...]")
                    parts.append("")
            except Exception:
                parts.append("Response: Error reading response data")
                parts.append("")
    except Exception:
        parts.append("HTTP Messages: Error accessing messages")
        parts.append("")
    return "\n".join(parts)
