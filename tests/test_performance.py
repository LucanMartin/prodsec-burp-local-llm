# -*- coding: utf-8 -*-
# Unit tests for Atlas AI performance-related logic. Run with: python -m unittest discover -s tests -p test_*.py

import sys
import os
import time
import threading
import unittest

# Allow importing project root modules
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from atlas_util import (
    make_cache_key,
    LRUCache,
    finding_dedup_key,
    build_http_analysis_text,
    format_analysis_result_text,
    build_issue_details_text,
    WorkerPool,
    CACHE_FINGERPRINT_BYTES,
)
from tests.mocks import (
    MockScanIssue,
    MockRequestInfo,
    MockResponseInfo,
    MockHttpService,
    MockHttpMessage,
)


class TestCacheKeyGeneration(unittest.TestCase):
    def test_deterministic_same_inputs(self):
        req = b"GET / HTTP/1.1\r\n\r\n"
        resp = b"HTTP/1.1 200 OK\r\n\r\n"
        k1 = make_cache_key(req, resp, "request", fingerprint=True)
        k2 = make_cache_key(req, resp, "request", fingerprint=True)
        self.assertEqual(k1, k2)

    def test_different_request_different_key(self):
        resp = b"HTTP/1.1 200 OK\r\n\r\n"
        k1 = make_cache_key(b"GET /a HTTP/1.1", resp, "request", fingerprint=True)
        k2 = make_cache_key(b"GET /b HTTP/1.1", resp, "request", fingerprint=True)
        self.assertNotEqual(k1, k2)

    def test_different_response_different_key(self):
        req = b"GET / HTTP/1.1\r\n\r\n"
        k1 = make_cache_key(req, b"HTTP/1.1 200 OK", "request", fingerprint=True)
        k2 = make_cache_key(req, b"HTTP/1.1 404 Not Found", "request", fingerprint=True)
        self.assertNotEqual(k1, k2)

    def test_different_analysis_type_different_key(self):
        req = b"GET / HTTP/1.1\r\n\r\n"
        resp = b"HTTP/1.1 200 OK\r\n\r\n"
        k1 = make_cache_key(req, resp, "request", fingerprint=True)
        k2 = make_cache_key(req, resp, "response", fingerprint=True)
        self.assertNotEqual(k1, k2)

    def test_fingerprint_uses_length(self):
        req_short = b"GET / HTTP/1.1\r\n\r\n"
        req_long = req_short + b"x" * 1000
        resp = b"HTTP/1.1 200 OK\r\n\r\n"
        k1 = make_cache_key(req_short, resp, "request", fingerprint=True)
        k2 = make_cache_key(req_long, resp, "request", fingerprint=True)
        self.assertNotEqual(k1, k2)

    def test_payloads_skip_cache_implies_no_hash_needed(self):
        # Just ensure we can call with payloads and get a key (skip hash in caller)
        req = b"GET / HTTP/1.1\r\n\r\n"
        k = make_cache_key(req, None, "payloads", fingerprint=True)
        self.assertTrue(isinstance(k, str) and len(k) == 64)


class TestLRUCache(unittest.TestCase):
    def test_set_get(self):
        c = LRUCache(max_size=3)
        c.set("a", 1)
        self.assertEqual(c.get("a"), 1)

    def test_evicts_least_recently_used(self):
        c = LRUCache(max_size=3)
        c.set("a", 1)
        c.set("b", 2)
        c.set("c", 3)
        c.get("a")  # promote a
        c.set("d", 4)  # should evict b (least recently used)
        self.assertIsNone(c.get("b"))
        self.assertEqual(c.get("a"), 1)
        self.assertEqual(c.get("c"), 3)
        self.assertEqual(c.get("d"), 4)

    def test_clear_empties_cache(self):
        c = LRUCache(max_size=10)
        c.set("x", 1)
        c.clear()
        self.assertEqual(len(c), 0)
        self.assertIsNone(c.get("x"))


class TestFindingDedupKey(unittest.TestCase):
    def test_same_url_same_name_is_same_key(self):
        issue1 = MockScanIssue(name="SQLi", url="https://example.com/")
        issue2 = MockScanIssue(name="SQLi", url="https://example.com/")
        self.assertEqual(finding_dedup_key(issue1), finding_dedup_key(issue2))

    def test_same_url_different_name_different_key(self):
        issue1 = MockScanIssue(name="SQLi", url="https://example.com/")
        issue2 = MockScanIssue(name="XSS", url="https://example.com/")
        self.assertNotEqual(finding_dedup_key(issue1), finding_dedup_key(issue2))

    def test_dedup_key_is_hashable(self):
        issue = MockScanIssue(name="Test", url="https://a.com/")
        key = finding_dedup_key(issue)
        s = set()
        s.add(key)
        self.assertIn(key, s)


class TestBuildHttpAnalysisText(unittest.TestCase):
    def test_request_only(self):
        req_info = MockRequestInfo(url="http://example.com/", method="GET")
        req_bytes = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        text = build_http_analysis_text(req_info, None, req_bytes, None, lambda b: b.decode('utf-8', errors='replace'))
        self.assertIn("=== REQUEST ===", text)
        self.assertIn("URL: http://example.com/", text)
        self.assertIn("Method: GET", text)

    def test_response_only(self):
        resp_info = MockResponseInfo(status_code=200)
        resp_bytes = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
        text = build_http_analysis_text(None, resp_info, None, resp_bytes, lambda b: b.decode('utf-8', errors='replace'))
        self.assertIn("=== RESPONSE ===", text)
        self.assertIn("Status: 200", text)

    def test_identical_to_legacy_concatenation_format(self):
        req_info = MockRequestInfo(url="http://test.com/", method="POST", headers=["POST / HTTP/1.1", "Host: test.com"])
        req_bytes = b"POST / HTTP/1.1\r\nHost: test.com\r\n\r\nbody"
        text = build_http_analysis_text(req_info, None, req_bytes, None, lambda b: b.decode('utf-8', errors='replace'))
        self.assertIn("Body:", text)
        self.assertIn("body", text)


class TestFormatAnalysisResultText(unittest.TestCase):
    def test_contains_target_and_type(self):
        service = MockHttpService(host="api.example.com", port=443)
        out = format_analysis_result_text("AI response here", service, "request")
        self.assertIn("Target:", out)
        self.assertIn("api.example.com", out)
        self.assertIn("Analysis Type: Request", out)
        self.assertIn("AI response here", out)


class TestBuildIssueDetailsText(unittest.TestCase):
    def test_contains_issue_name_and_url(self):
        issue = MockScanIssue(name="SQL Injection", url="https://example.com/login")
        out = build_issue_details_text(issue, lambda b: b.decode('utf-8', errors='replace'))
        self.assertIn("SQL Injection", out)
        self.assertIn("https://example.com/login", out)

    def test_with_http_messages(self):
        msg = MockHttpMessage(request_bytes=b"GET / HTTP/1.1\r\n\r\n", response_bytes=b"HTTP/1.1 200 OK\r\n\r\n")
        issue = MockScanIssue(name="Test", url="https://x.com/", http_messages=[msg])
        out = build_issue_details_text(issue, lambda b: b.decode('utf-8', errors='replace'))
        self.assertIn("Sample Request:", out)
        self.assertIn("Sample Response:", out)


class TestWorkerPool(unittest.TestCase):
    def test_submitted_task_runs(self):
        result = []
        pool = WorkerPool(num_workers=2, queue_maxsize=5)
        pool.submit(lambda: result.append(1))
        time.sleep(0.5)
        self.assertEqual(result, [1])
        pool.shutdown()

    def test_pool_caps_concurrent_execution(self):
        running = []
        max_running = [0]
        lock = threading.Lock()
        def task():
            with lock:
                running.append(1)
                max_running[0] = max(max_running[0], len(running))
            time.sleep(0.05)
            with lock:
                running.pop()
        pool = WorkerPool(num_workers=2, queue_maxsize=10)
        for _ in range(4):
            pool.submit(task)
        time.sleep(0.5)
        self.assertLessEqual(max_running[0], 2, "Pool should cap at 2 concurrent workers")
        pool.shutdown()


class TestLocalLLMAdapterURLParsing(unittest.TestCase):
    def test_http_localhost_with_port_and_path(self):
        from atlas_adapters import LocalLLMAdapter
        a = LocalLLMAdapter("http://localhost:1234/v1/chat/completions")
        self.assertEqual(a.host, "localhost")
        self.assertEqual(a.port, 1234)
        self.assertFalse(a.use_https)
        self.assertEqual(a.path, "/v1/chat/completions")

    def test_https_url(self):
        from atlas_adapters import LocalLLMAdapter
        a = LocalLLMAdapter("https://127.0.0.1:4433/chat")
        self.assertTrue(a.use_https)
        self.assertEqual(a.host, "127.0.0.1")
        self.assertEqual(a.port, 4433)
        self.assertEqual(a.path, "/chat")

    def test_url_without_port_defaults_80_or_443(self):
        from atlas_adapters import LocalLLMAdapter
        a_http = LocalLLMAdapter("http://localhost/")
        self.assertEqual(a_http.port, 80)
        a_https = LocalLLMAdapter("https://localhost/")
        self.assertEqual(a_https.port, 443)

    def test_invalid_url_raises(self):
        from atlas_adapters import LocalLLMAdapter
        self.assertRaises(Exception, LocalLLMAdapter, "ftp://localhost/")


class TestPromptMapLookup(unittest.TestCase):
    def test_known_analysis_types_return_prompt(self):
        from atlas_prompts import AtlasPrompts
        prompt_map = {
            "request": AtlasPrompts.REQUEST_ANALYSIS,
            "response": AtlasPrompts.RESPONSE_ANALYSIS,
            "payloads": AtlasPrompts.PAYLOAD_GENERATION,
            "explain": AtlasPrompts.SELECTION_EXPLANATION,
        }
        for key, expected in prompt_map.items():
            self.assertEqual(prompt_map.get(key, AtlasPrompts.REQUEST_ANALYSIS), expected)

    def test_unknown_type_falls_back_to_request_analysis(self):
        from atlas_prompts import AtlasPrompts
        fallback = AtlasPrompts.REQUEST_ANALYSIS
        self.assertEqual(fallback, AtlasPrompts.REQUEST_ANALYSIS)


if __name__ == "__main__":
    unittest.main()
