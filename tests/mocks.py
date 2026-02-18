# -*- coding: utf-8 -*-
# Mocks for testing Atlas AI logic without Burp Suite or JVM.


class MockHttpService(object):
    def __init__(self, host="example.com", port=443, protocol="https"):
        self._host = host
        self._port = port
        self._protocol = protocol

    def getHost(self):
        return self._host

    def getPort(self):
        return self._port

    def getProtocol(self):
        return self._protocol


class MockRequestInfo(object):
    def __init__(self, url="http://example.com/", method="GET", headers=None, body_offset=0):
        self._url = url
        self._method = method
        self._headers = headers or ["GET / HTTP/1.1", "Host: example.com"]
        self._body_offset = body_offset

    def getUrl(self):
        return self._url

    def getMethod(self):
        return self._method

    def getHeaders(self):
        return self._headers

    def getBodyOffset(self):
        return self._body_offset


class MockResponseInfo(object):
    def __init__(self, status_code=200, headers=None, body_offset=0):
        self._status_code = status_code
        self._headers = headers or ["HTTP/1.1 200 OK", "Content-Type: text/html"]
        self._body_offset = body_offset

    def getStatusCode(self):
        return self._status_code

    def getHeaders(self):
        return self._headers

    def getBodyOffset(self):
        return self._body_offset


class MockScanIssue(object):
    def __init__(self, name="Test Issue", url=None, severity="High", confidence="Certain",
                 detail=None, background=None, remediation=None, http_messages=None):
        self._name = name
        self._url = url or "https://example.com/path"
        self._severity = severity
        self._confidence = confidence
        self._detail = detail or ""
        self._background = background or ""
        self._remediation = remediation or ""
        self._http_messages = http_messages or []

    def getIssueName(self):
        return self._name

    def getUrl(self):
        return self._url

    def getSeverity(self):
        return self._severity

    def getConfidence(self):
        return self._confidence

    def getIssueDetail(self):
        return self._detail

    def getIssueBackground(self):
        return self._background

    def getRemediationDetail(self):
        return self._remediation

    def getHttpMessages(self):
        return self._http_messages


class MockHttpMessage(object):
    def __init__(self, request_bytes=None, response_bytes=None):
        self._request = request_bytes or b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        self._response = response_bytes or b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"

    def getRequest(self):
        return self._request

    def getResponse(self):
        return self._response


class MockHelpers(object):
    @staticmethod
    def bytesToString(data):
        if data is None:
            return ""
        if hasattr(data, 'decode'):
            return data.decode('utf-8', errors='replace')
        return str(data)

    @staticmethod
    def stringToBytes(s):
        if isinstance(s, str):
            return s.encode('utf-8')
        return s


class MockBurpCallbacks(object):
    def __init__(self):
        self._helpers = MockHelpers()
        self._settings = {}

    def getHelpers(self):
        return self._helpers

    def loadExtensionSetting(self, key):
        return self._settings.get(key)

    def saveExtensionSetting(self, key, value):
        self._settings[key] = value
