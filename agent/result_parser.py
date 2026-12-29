"""Module to parse zap json results."""

import dataclasses
import html
import json
import re
import time
from typing import Any
from urllib import parse

from markdownify import markdownify as md
from ostorlab.agent.kb import kb
from ostorlab.agent.mixins import agent_report_vulnerability_mixin as vuln_mixin
from ostorlab.assets import domain_name

RISK_RATING_MAPPING = {
    0: vuln_mixin.RiskRating.INFO,
    1: vuln_mixin.RiskRating.LOW,
    2: vuln_mixin.RiskRating.MEDIUM,
    3: vuln_mixin.RiskRating.HIGH,
}

CONFIDENCE_MAPPING = {
    0: "FALSE_POSITIVE",
    1: "LOW",
    2: "MEDIUM",
    3: "HIGH",
    4: "CONFIRMED",
}


def _map_risk_rating(risk: int, confidence: int) -> vuln_mixin.RiskRating:
    """Map Zap risk and confidence to Ostorlab's risk."""
    if CONFIDENCE_MAPPING[confidence] in ("CONFIRMED", "HIGH"):
        return RISK_RATING_MAPPING[risk]
    else:
        return vuln_mixin.RiskRating.POTENTIALLY


RELATIVE_PATH_CONFUSION_TITLE = "Relative Path Confusion"

NON_STORABLE_CONTENT_TITLE = "Non-Storable Content"

COOKIE_SLACK_DETECTOR_TITLE = "Cookie Slack Detector"

PROXY_DISCLOSURE_TITLE = "Proxy Disclosure"
TIMESTAMP_DISCLOSURE_UNIX_TITLE = "Timestamp Disclosure - Unix"
USER_AGENT_FUZZER_TITLE = "User Agent Fuzzer"
INTEGER_OVERFLOW_TITLE = "Integer Overflow Error"
SERVER_VERSION_INFO_LEAK_TITLE = (
    'Server Leaks Version Information via "Server" HTTP Response Header Field'
)
X_CONTENT_TYPE_OPTIONS_MISSING_TITLE = "X-Content-Type-Options Header Missing"
CORS_HEADER_TITLE = "CORS Header"
INFORMATION_IN_STORAGE_TITLE_PREFIX = "Information Disclosure - Information in Browser"
RETRIEVED_FROM_CACHE_TITLE = "Retrieved from Cache"
DANGEROUS_JS_FUNCTIONS_TITLE = "Dangerous JS Functions"
SUSPICIOUS_COMMENTS_TITLE = "Information Disclosure - Suspicious Comments"
CROSS_ORIGIN_RESOURCE_POLICY_TITLE = (
    "Cross-Origin-Resource-Policy Header Missing or Invalid"
)
CROSS_ORIGIN_OPENER_POLICY_TITLE = (
    "Cross-Origin-Opener-Policy Header Missing or Invalid"
)
CSP_HEADER_NOT_SET_TITLE = "Content Security Policy (CSP) Header Not Set"
HTTPS_CONTENT_AVAILABLE_VIA_HTTP_TITLE = "HTTPS Content Available via HTTP"
PERMISSIONS_POLICY_HEADER_NOT_SET_TITLE = "Permissions Policy Header Not Set"
STRICT_TRANSPORT_SECURITY_HEADER_NOT_SET_TITLE = (
    "Strict-Transport-Security Header Not Set"
)
BIG_REDIRECT_TITLE = "Big Redirect Detected (Potential Sensitive Information Leak)"

# ZAP's "Relative Path Confusion" rule (active scanner 10051) appends a random path
# to the scanned URL and raises an alert when the response contains relative resource
# references while the content type cannot rule out cross-content parsing. When the
# appended path returns the site's HTML shell as "text/html", the server explicitly
# serves an HTML document: there is no CSS/JS cross-content confusion, so those alerts
# are false positives.
_CONTENT_TYPE_LINE_PATTERN = re.compile(r'A Content Type of "([^"]*)" was specified')


def is_html_document_response(otherinfo: str | None) -> bool:
    """Whether the rule's extra info names ``text/html`` as the response content type.

    Args:
        otherinfo: The raw ``otherinfo`` of the alert, as produced by the ZAP rule.

    Returns:
        True when the response served at the appended path was an HTML document
        (``text/html``), False otherwise.
    """
    if otherinfo is None:
        return False
    match = _CONTENT_TYPE_LINE_PATTERN.search(otherinfo)
    return match is not None and match.group(1).lower().startswith("text/html")


# ZAP's "Non-Storable Content" rule (passive scanner 10049, alert ref 10049-1) raises
# when a response is not storable by a cache. When a response carries no cache directives
# (Expires, max-age, s-maxage, public) and its status code is not cacheable by default,
# the rule uses the status code itself as the instance evidence. HTTP 429 (Too Many
# Requests) is a rate-limit error response: it is transient and holds no content worth
# caching, so flagging it as non-storable is a false positive.
_RATE_LIMIT_STATUS_CODE = "429"


def is_rate_limit_response(evidence: str | None) -> bool:
    """Whether the alert's evidence is an HTTP 429 (rate-limit) status code.

    Args:
        evidence: The raw ``evidence`` of the alert instance, as produced by the ZAP rule.

    Returns:
        True when the evidence is the HTTP 429 status code, False otherwise.
    """
    return evidence == _RATE_LIMIT_STATUS_CODE


# ZAP's "Cookie Slack Detector" rule (active scanner 90027) drops one cookie per request
# and compares the response length against a baseline. When re-adding all cookies still
# does not restore the baseline, the rule reports that dropping the cookie "invalidated
# the session" (message ascanbeta.cookieslack.session.destroyed). Hotjar's analytics
# cookies (all "_hj"-prefixed, e.g. "_hjSessionUser_<siteId>") are third-party tracking
# identifiers, not application session cookies: a response-length change on a static asset
# is noise, so those alerts are false positives.
_HOTJAR_ANALYTICS_COOKIE_PREFIX = "_hj"
_SESSION_DESTROYED_COOKIE_PATTERN = re.compile(r"invalidated the session: \[([^\]]+)\]")


def is_third_party_analytics_cookie(otherinfo: str | None) -> bool:
    """Whether the alert's extra info names a Hotjar analytics cookie as the dropped session cookie.

    Args:
        otherinfo: The raw ``otherinfo`` of the alert, as produced by the ZAP rule.

    Returns:
        True when the rule reported that a Hotjar analytics cookie (``_hj*``) invalidated
        the session, False otherwise.
    """
    if otherinfo is None:
        return False
    match = _SESSION_DESTROYED_COOKIE_PATTERN.search(otherinfo)
    if match is None:
        return False
    return match.group(1).strip().lower().startswith(_HOTJAR_ANALYTICS_COOKIE_PREFIX)


# ZAP's "Proxy Disclosure" rule (active scanner 40025) walks the path between ZAP and the
# origin by sending TRACE/OPTIONS requests with increasing "Max-Forwards" values and records
# a new node whenever the Server banner (or the response status code) changes between
# iterations; a TRACK request to a random path fingerprints the origin server. An origin
# that answers the different Max-Forwards iterations with different status codes while
# keeping its own banner is recorded twice: once in the "proxy servers" list and once as the
# "web/application server". When every identified "proxy" carries exactly the origin's own
# banner, there is no distinct intermediate hop, so those alerts are false positives.
_PROXY_SERVERS_SECTION_HEADER = "the following proxy servers have been identified"
_WEB_SERVER_SECTION_HEADER = "the following web/application server has been identified"
_SILENT_PROXY_SECTION_HEADER = "proxy servers were identified"
_SECTION_BULLET_PREFIX = "- "


def is_origin_banner_reported_as_proxy(otherinfo: str | None) -> bool:
    """Whether the rule's extra info lists only the origin's own banner as the proxy.

    Args:
        otherinfo: The raw ``otherinfo`` of the alert, as produced by the ZAP rule.

    Returns:
        True when every identified "proxy server" carries the same identifier(s) as the
        "web/application server" and no 'silent' proxy is reported, False otherwise.
    """
    if otherinfo is None:
        return False
    lowered = otherinfo.lower()
    if _SILENT_PROXY_SECTION_HEADER in lowered:
        return False
    proxy_servers: list[str] = []
    web_servers: list[str] = []
    in_proxy_section = False
    in_web_section = False
    for line in otherinfo.splitlines():
        lowered_line = line.lower()
        if _PROXY_SERVERS_SECTION_HEADER in lowered_line:
            in_proxy_section = True
            in_web_section = False
        elif _WEB_SERVER_SECTION_HEADER in lowered_line:
            in_proxy_section = False
            in_web_section = True
        elif in_proxy_section and line.startswith(_SECTION_BULLET_PREFIX):
            proxy_servers.append(line[len(_SECTION_BULLET_PREFIX) :].strip())
        elif in_web_section and line.startswith(_SECTION_BULLET_PREFIX):
            web_servers.append(line[len(_SECTION_BULLET_PREFIX) :].strip())
    if not proxy_servers or not web_servers:
        return False
    return set(proxy_servers).issubset(set(web_servers))


# ZAP's "Timestamp Disclosure - Unix" rule (passive scanner 10096) matches every
# 10-digit number (e.g. a JS bundle's build/cache-busting literal) and reports it as
# a disclosed Unix timestamp whenever it parses to a date within roughly the last or
# next 10 years. A number that resolves to a FUTURE date cannot be a disclosed
# timestamp of a past event (creation/modification/registration dates are all in the
# past); it is a coincidental numeric literal, so those alerts are false positives.
# Genuine past-dated timestamps still report.
#
# A past-dated 10-digit literal inside a static JavaScript bundle (a minified
# build artefact such as "index-DIkByiun.js") is the same coincidental-literal case:
# bundles are dense with arbitrary integers (version numbers, cache-busting values,
# coordinates, ids) that ZAP's greedy regex matches by chance, with no server
# timestamp or sensitive disclosure shown. Those alerts are false positives too;
# genuine past-dated timestamps on HTML pages and API responses still report.


def is_future_timestamp(evidence: str | None) -> bool:
    """Whether the alert's evidence is a Unix timestamp that resolves to a future date.

    Args:
        evidence: The raw ``evidence`` of the alert instance, as produced by the ZAP rule.

    Returns:
        True when the evidence parses to an integer Unix-timestamp (seconds) that is
        in the future, False otherwise (None, non-numeric, or a past timestamp).
    """
    if evidence is None:
        return False
    try:
        timestamp = int(evidence)
    except ValueError:
        return False
    return timestamp > int(time.time())


# ZAP's "User Agent Fuzzer" rule (active scanner 10104) sends requests with fuzzed
# User-Agent values and compares the response status code and the hash of the response
# body against the original response. The alert it raises, however, only records the
# fuzzed request itself (param "Header User-Agent" + attack = the fuzzed User-Agent):
# neither the baseline response, the fuzzed response, nor the status / body-hash
# comparison is part of the payload, so the rule's premise -- an observed response
# difference -- is never demonstrated. On modern dynamic sites the body hash changes
# between any two requests, so the rule fires on benign pages whose content is not
# User-Agent dependent.
def is_user_agent_fuzz_without_response_difference(
    otherinfo: str | None, evidence: str | None
) -> bool:
    """Whether a User Agent Fuzzer alert stores no demonstration of a response difference.

    Args:
        otherinfo: The raw ``otherinfo`` of the alert, as produced by the ZAP rule.
        evidence: The raw ``evidence`` of the alert instance, as produced by the ZAP rule.

    Returns:
        True when the alert payload carries neither extra info nor evidence that could
        evidence a response difference, False otherwise.
    """
    return not bool(otherinfo) and not bool(evidence)


# ZAP's "Server Header Version Information Leak" rule (passive scanner 10036, alert ref
# 10036-2) matches any digit in the Server response header and reports a version leak.
# Product names that embed a digit -- e.g. Amazon S3's "AmazonS3" banner -- are
# versionless, so those alerts are false positives. A genuine version leak carries a numeric
# version token separated from the product name: "Apache/2.4.1 (Unix)", "nginx/1.18.0",
# "Microsoft-IIS/10.0", "OFE/0.1" or "Oracle-Application-Server-11g".
_VERSION_TOKEN_PATTERN = re.compile(
    r"(?:^|[()/\s_-])\d+(?:\.\d+)*(?:\.(?:v\d+|x)|[a-z])?(?=$|[()/\s_-])", re.IGNORECASE
)


def is_versionless_server_banner(evidence: str | None) -> bool:
    """Whether the alert's evidence is a Server banner with digits but no version token.

    Args:
        evidence: The raw ``evidence`` of the alert instance, i.e. the Server header value.

    Returns:
        True when the banner embeds a digit that is not part of a separated numeric version
        token (e.g. "AmazonS3"), False otherwise.
    """
    if not evidence:
        return False
    return _VERSION_TOKEN_PATTERN.search(evidence) is None


# ZAP's "X-Content-Type-Options Header Missing" rule (passive scanner 10021) flags any
# response that lacks the "X-Content-Type-Options: nosniff" header. The
# "/.well-known/vercel/security/static/" path serves Vercel's platform security-challenge
# static assets (e.g. "challenge.v2.min.js"): the header behaviour there is controlled by
# the Vercel platform, the response is a static JavaScript file served with a JavaScript
# content type, and the anti-MIME-sniffing concern does not apply, so those alerts are
# false positives.
def is_vercel_security_challenge_static_asset(uri: str | None) -> bool:
    """Whether the alert's URI is a Vercel platform security-challenge static asset.

    Args:
        uri: The raw ``uri`` of the alert instance, as produced by the ZAP rule.

    Returns:
        True when the URI path is under Vercel's "/.well-known/vercel/security/static/"
        security-challenge path, False otherwise.
    """
    if uri is None or uri == "":
        return False
    return parse.urlparse(uri).path.startswith("/.well-known/vercel/security/static/")


# ZAP's "Integer Overflow Error" rule (active scanner 30003, IntegerOverflowScanRule)
# injects oversized integer payloads into each parameter and raises the alert whenever the
# server responds with HTTP 500. The rule conflates "the server errored on a big number
# input" with integer arithmetic overflow: an HTTP 500 on oversized input is a generic
# server error (input validation, an unhandled exception, rate limiting, ...) and does not
# demonstrate any overflow, parser or crash detail. The alert evidence is the HTTP response
# status line (e.g. "HTTP/1.1 500 Internal Server Error"), which is exactly what marks
# these alerts as false positives.
_HTTP_500_STATUS_PATTERN = re.compile(r"^HTTP/\d+(?:\.\d+)?\s+500\b", re.IGNORECASE)


def is_http_500_response(evidence: str | None) -> bool:
    """Whether the alert's evidence is an HTTP 500 (server error) response status line.

    Args:
        evidence: The raw ``evidence`` of the alert instance, i.e. the HTTP response status line.

    Returns:
        True when the evidence is an ``HTTP/1.x 500 ...`` / ``HTTP/2 500 ...`` status line,
        False otherwise.
    """
    if not evidence:
        return False
    return _HTTP_500_STATUS_PATTERN.match(evidence) is not None


# ZAP's "Information Disclosure - Information in Browser <storage>" alerts come from the
# client add-on rule InformationInStorageScanRule (plugin id 120000). The rule raises one
# informational alert whenever a value is stored in the browser's localStorage or
# sessionStorage, using the storage key as the instance param and "The following data
# (key=value) was set: <key>=<value>" as the alert extra info. Hotjar's analytics
# identifiers (session/user/viewport ids such as "hjActiveViewportIds", "hjViewportId" and
# "_hj*" keys) are third-party tracking tokens, not user or secret data, so alerts
# reporting a Hotjar storage key are false positives. A stored value that is literally the
# string "null" is a placeholder, not data, so those alerts are false positives too.
_HOTJAR_ANALYTICS_STORAGE_KEY_PREFIXES = ("_hj", "hj")

_STORAGE_VALUE_SET_PATTERN = re.compile(r"was set:[ \t]*([^=\n]+)=(.*?)(?=\n|$)")


def is_hotjar_analytics_storage_key(param: str | None) -> bool:
    """Whether the alert's storage key is a Hotjar analytics identifier.

    Args:
        param: The alert instance's param, i.e. the browser-storage key the rule reports.

    Returns:
        True when the storage key starts with Hotjar's analytics prefixes (``_hj`` or
        ``hj``, e.g. ``hjActiveViewportIds``), False otherwise.
    """
    if param is None:
        return False
    lowered = param.lower()
    return lowered.startswith(_HOTJAR_ANALYTICS_STORAGE_KEY_PREFIXES)


def is_null_placeholder_storage_value(otherinfo: str | None, param: str | None) -> bool:
    """Whether the alert's stored value is the literal string ``null``.

    Args:
        otherinfo: The raw alert metadata, which can contain several key/value lines.
        param: The current instance's storage key.

    Returns:
        True when the stored value is ``null`` (with or without surrounding quotes, which
        markdownify adds for string values), False otherwise.
    """
    if otherinfo is None or param is None or param == "":
        return False
    for match in _STORAGE_VALUE_SET_PATTERN.finditer(otherinfo):
        if html.unescape(match.group(1)).strip() != param:
            continue
        value = html.unescape(match.group(2)).strip().strip('"').strip("'").lower()
        if value == "null":
            return True
    return False


# ZAP's "Retrieved from Cache" rule (passive scanner 10050, RetrievedFromCacheScanRule)
# raises whenever the response carries an "X-Cache" header with a "HIT" value or a valid
# non-negative "Age" header, on the premise that content served from a *shared* cache
# (typically a proxy cache on a corporate/educational local network) may leak
# user-specific or sensitive data. A public CDN such as Amazon CloudFront serves the
# same public response to every user (e.g. an unauthenticated landing page whose
# "X-Cache" value is "Hit from cloudfront"); there is no user-specific or private
# content in that cache, so those alerts are false positives.
_CLOUDFRONT_CDN_MARKER = "cloudfront"


def is_public_cdn_cache_hit(evidence: str | None) -> bool:
    """Whether the alert's evidence identifies a public CDN (CloudFront) cache hit.

    Args:
        evidence: The raw ``evidence`` of the alert instance, i.e. the "X-Cache" header
            value reported by the rule (e.g. ``"Hit from cloudfront"``).

    Returns:
        True when the evidence names CloudFront (a public CDN serving a public response),
        False otherwise.
    """
    if evidence is None:
        return False
    return _CLOUDFRONT_CDN_MARKER in evidence.lower()


# Limit this compatibility filter to the reported ZAP 2.15.0 alert shape.
# Newer rules can observe an ACAO header even when raw evidence extraction fails.
def is_cors_header_without_acao_evidence(evidence: str | None) -> bool:
    """Whether a "CORS Header" alert records no observed Access-Control-Allow-Origin evidence.

    Args:
        evidence: The raw ``evidence`` of the alert instance, i.e. the observed
            "Access-Control-Allow-Origin" response header line.

    Returns:
        True when the instance carries no ACAO evidence line, False otherwise.
    """
    return evidence is None or evidence == ""


# ZAP's "Cross-Origin-Resource-Policy Header Missing or Invalid" alert is the CORP sub-rule of
# the "Insufficient Site Isolation Against Spectre" passive scanner (active rule 90004,
# SiteIsolationScanRule, alert ref 90004-1). The sub-rule skips responses that already carry a
# CORS header ("access-control-allow-*"), then raises whenever the "Cross-Origin-Resource-Policy"
# response header is absent (with empty evidence) or is present but holds an invalid value (with
# the header value as the evidence). CORP is an opt-in Spectre side-channel hardening header: its
# absence on a response is not a demonstrated vulnerability and shows no embedding risk, so the
# header-absent (empty-evidence) form is a false positive. The header-present-but-invalid form
# (evidenced by the actual header value) still reports.
def is_missing_corp_header(evidence: str | None) -> bool:
    """Whether a Cross-Origin-Resource-Policy alert records no header evidence (header absent).

    Args:
        evidence: The raw ``evidence`` of the alert instance, as produced by the ZAP rule.

    Returns:
        True when the instance carries no evidence, i.e. the CORP response header was absent,
        False otherwise.
    """
    return evidence is None or evidence == ""


# ZAP's "Cross-Origin-Opener-Policy Header Missing or Invalid" alert is the COOP sub-rule of
# the "Insufficient Site Isolation Against Spectre" passive scanner (active rule 90004,
# SiteIsolationScanRule, alert ref 90004-3). The sub-rule accepts only the "same-origin"
# directive and reports every other header value as missing or invalid, including the legal
# non-default directives defined by the HTML spec ("same-origin-allow-popups" and
# "noopener-allow-popups"). A present header carrying one of those valid directives is neither
# missing nor invalid, so those alerts are false positives. The HTML spec parses the header
# as an RFC 8941 structured field token, whose value is case-sensitive: mixed-case forms do
# not match any recognised token and browsers fall back to the default "unsafe-none", so
# only the exact lowercase tokens are suppressed. The default opt-out "unsafe-none" and
# unrecognised values also still report.
_VALID_ISOLATING_COOP_DIRECTIVES = frozenset(
    {"same-origin", "same-origin-allow-popups", "noopener-allow-popups"}
)


def is_valid_coop_directive(evidence: str | None) -> bool:
    """Whether the alert's evidence is an exact valid isolating COOP directive.

    Args:
        evidence: The raw ``evidence`` of the alert instance, as produced by the ZAP rule.

    Returns:
        True when the trimmed evidence is exactly one of the case-sensitive
        Cross-Origin-Opener-Policy token values ``same-origin``,
        ``same-origin-allow-popups`` or ``noopener-allow-popups``, False otherwise.
    """
    if evidence is None:
        return False
    return evidence.strip() in _VALID_ISOLATING_COOP_DIRECTIVES


# ZAP's "Dangerous JS Functions" rule (passive scanner 10110, JsFunctionScanRule) scans
# HTML <script> elements and the bodies of JavaScript responses for dangerous function
# tokens (eval, $eval, trustAsHtml, bypassSecurityTrust*, ...) and raises an alert whenever
# one appears. The alert evidence is only the bare matched token (e.g. "eval("), with no
# data flow, reachability or untrusted input shown. Bundlers and runtimes (Vue, webpack, ...)
# routinely emit these tokens inside minified page bundles, so a token found in a standalone
# JavaScript bundle file does not demonstrate dangerous use: those alerts are false
# positives. Tokens inside an HTML page's inline <script> elements still report.
_JS_BUNDLE_PATH_PATTERN = re.compile(r"\.(?:js|mjs|cjs)$", re.IGNORECASE)


def is_js_bundle_uri(uri: str | None) -> bool:
    """Whether the alert's URI points at a standalone JavaScript bundle file.

    Args:
        uri: The raw ``uri`` of the alert instance, as produced by the ZAP rule.

    Returns:
        True when the URI path names a bundled JavaScript file (``.js``, ``.mjs`` or
        ``.cjs``), False otherwise.
    """
    if uri is None or uri == "":
        return False
    return _JS_BUNDLE_PATH_PATTERN.search(parse.urlparse(uri).path) is not None


# ZAP's "HTTPS Content Available via HTTP" rule (active scanner 10047,
# HttpsAsHttpScanRule) re-requests every HTTPS URL over HTTP and raises when the HTTP
# endpoint responds with 200. Imperva/Incapsula's "/_Incapsula_Resource" path serves the
# WAF's client-challenge asset: it is edge/protection infrastructure served over both
# schemes, not application content, so no application data is exposed in cleartext.
# Alerts on that resource are false positives.
_INCAPSULA_RESOURCE_PATH = "/_Incapsula_Resource"


def is_incapsula_waf_resource(uri: str | None) -> bool:
    """Whether the alert's URI path is the Imperva/Incapsula WAF challenge resource.

    Args:
        uri: The raw ``uri`` of the alert instance, as produced by the ZAP rule.

    Returns:
        True when the URI path is ``/_Incapsula_Resource``, False otherwise.
    """
    if uri is None or uri == "":
        return False
    return parse.urlparse(uri).path == _INCAPSULA_RESOURCE_PATH


# ZAP's "Strict-Transport-Security Header Not Set" rule (passive scanner 10035,
# StrictTransportSecurityScanRule) flags every HTTPS response that lacks the
# Strict-Transport-Security header. Cloudflare serves its bot-challenge interstitial from
# the "/cdn-cgi/challenge-platform/" path: it is edge/protection infrastructure, not the
# application, so the absence of HSTS on a challenge response does not show that the
# application's own HTTPS responses omit the header. Alerts on that resource are false
# positives.
_CLOUDFLARE_CHALLENGE_PLATFORM_PATH_PREFIX = "/cdn-cgi/challenge-platform/"


def is_cloudflare_challenge_platform_uri(uri: str | None) -> bool:
    """Whether the alert's URI path is Cloudflare's bot-challenge platform.

    Args:
        uri: The raw ``uri`` of the alert instance, as produced by the ZAP rule.

    Returns:
        True when the URI path is under ``/cdn-cgi/challenge-platform/``, False otherwise.
    """
    if uri is None or uri == "":
        return False
    return parse.urlparse(uri).path.startswith(
        _CLOUDFLARE_CHALLENGE_PLATFORM_PATH_PREFIX
    )


# ZAP's "Big Redirect Detected (Potential Sensitive Information Leak)" rule (passive
# scanner 10044, alert ref 10044-1) predicts a redirect response body size of the
# Location header length plus 300 bytes and raises an alert whenever the actual body is
# larger than that prediction. Any excess, even a few dozen bytes over the prediction,
# is reported as a possible PII leak although the alert records only the sizes and the
# Location header, never the body content. A redirect body of at most 512 bytes is still
# a small response and does not demonstrate the "large response" premise, regardless of
# how long the Location header is, so those alerts are false positives. Genuinely
# over-sized redirect bodies keep reporting.
#
# ZAP merges same-rule alerts for a site into one alert item with an ``instances`` list
# and concatenates each entry's extra info in ``otherinfo``, so every size pair is read
# from a line start (the Location header value in the first line cannot shadow the
# measurements) and aligned with its instance.
_BIG_REDIRECT_MAX_SMALL_BODY_BYTES = 512
_BIG_REDIRECT_PREDICTED_SIZE_PATTERN = re.compile(
    r"^Predicted response size:\s*(\d+)", re.MULTILINE
)
_BIG_REDIRECT_BODY_LENGTH_PATTERN = re.compile(
    r"^Response Body Length:\s*(\d+)", re.MULTILINE
)


def parse_big_redirect_size_pairs(otherinfo: str | None) -> list[tuple[int, int]]:
    """Extract the predicted size and response body length pairs from the alert extra info.

    Args:
        otherinfo: The raw ``otherinfo`` of the alert, as produced by the ZAP rule.

    Returns:
        A list of ``(predicted_size, body_length)`` pairs in the order they appear in
        ``otherinfo``. Empty when ``otherinfo`` is missing or does not carry one
        predicted size and one body length per entry.
    """
    if otherinfo is None:
        return []
    predicted_sizes = [
        int(match.group(1))
        for match in _BIG_REDIRECT_PREDICTED_SIZE_PATTERN.finditer(otherinfo)
    ]
    body_lengths = [
        int(match.group(1))
        for match in _BIG_REDIRECT_BODY_LENGTH_PATTERN.finditer(otherinfo)
    ]
    if len(predicted_sizes) == 0 or len(predicted_sizes) != len(body_lengths):
        return []
    return list(zip(predicted_sizes, body_lengths))


def is_small_redirect_body(predicted_size: int, body_length: int) -> bool:
    """Whether a Big Redirect alert's reported response body is small.

    Args:
        predicted_size: The predicted response size reported by the alert.
        body_length: The reported response body length.

    Returns:
        True when the body exceeds the predicted size and is at most
        ``_BIG_REDIRECT_MAX_SMALL_BODY_BYTES`` bytes, False otherwise.
    """
    return predicted_size < body_length <= _BIG_REDIRECT_MAX_SMALL_BODY_BYTES


# ZAP's "Information Disclosure - Suspicious Comments" rule (passive scanner 10027,
# InformationDisclosureSuspiciousCommentsScanRule) lexes JavaScript responses and
# matches every comment against payload words ("BUG", "BUGS", "TODO", "SELECT", ...)
# compiled as "\b<word>\b". The word frequently appears inside public vendor URL
# references embedded in comments -- e.g. "// See: https://bugs.webkit.org/show_bug.cgi"
# or "//reactrouter.com/en/main/routers/picking-a-router" -- where it is part of the
# URL's host or path, not prose. A comment that merely references a public URL (a
# bug-tracker link, framework documentation, ...) discloses no application information
# of its own, so those alerts are false positives. The rule records the matched
# comment (truncated to 128 chars) in the alert's "likely comment: ..." extra info
# (message variants pscanrules.informationdisclosuresuspiciouscomments.otherinfo and
# .otherinfo2, both ending the comment at the closing quote before ", see evidence
# field"), so whether the comment is a URL reference is readable from the alert's
# otherinfo alone. Comments carrying prose (e.g. "// BUG: hardcoded API key",
# "/* TODO */") do not begin with a URL reference and still report.
_URL_REFERENCE_COMMENT_PATTERN = re.compile(
    r'likely comment: "//\s*'
    r"(?:see\s*:\s*)?(?:https?://)?"
    r"(?P<host>(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,})"
    r"(?::\d+)?(?:/[^\x22\x27,]*)?",
    re.IGNORECASE,
)

# Dotted names that commonly identify intranet services rather than public
# references. A comment pointing at one of them still reports: it names an
# internal host and can disclose application infrastructure.
_INTERNAL_HOST_SUFFIXES = (
    ".local",
    ".lan",
    ".internal",
    ".corp",
    ".home",
    ".arpa",
    ".intranet",
    ".private",
    ".test",
    ".example",
    ".invalid",
)


def _is_public_reference_host(host: str) -> bool:
    """Whether a dotted host name refers to a public destination."""
    return not host.lower().rstrip(".").endswith(_INTERNAL_HOST_SUFFIXES)


def is_url_reference_comment(otherinfo: str | None) -> bool:
    """Whether the rule's matched comment is a reference to a public URL.

    Args:
        otherinfo: The raw ``otherinfo`` of the alert, as produced by the ZAP rule.

    Returns:
        True when the suspicious comment begins with a URL reference (a ``//<host>``
        line-comment link to a dotted public host, optionally after a "See:" lead-in
        and/or an ``http(s)://`` scheme), False otherwise. Dotted internal host names
        (``.local``, ``.lan``, ``.internal``, ``.corp``, ``.home``, ``.arpa`` and the
        other reserved suffixes) are not public references and keep their finding.
    """
    if otherinfo is None:
        return False
    match = _URL_REFERENCE_COMMENT_PATTERN.search(otherinfo)
    if match is None:
        return False
    return _is_public_reference_host(match.group("host"))


# ZAP's "Information Disclosure - Suspicious Comments" rule also matches its common
# payload words ("FROM", "USER", "SELECT", ...) in SPDX license headers and in the Ember
# template source embedded in JavaScript bundle comments (e.g. a createTemplateFactory
# block comment containing "{{! Copyright (c) HashiCorp, Inc. ... ~}}"). Those words are
# boilerplate or markup text, not comments disclosing application information, so an
# alert whose likely comment carries an SPDX license identifier is a false positive.
_LICENSE_HEADER_COMMENT_PATTERN = re.compile(
    r'likely comment: "[^"]*SPDX-License-Identifier:', re.IGNORECASE
)


def is_license_header_comment(otherinfo: str | None) -> bool:
    """Whether the rule's matched comment is an SPDX license header.

    Args:
        otherinfo: The raw ``otherinfo`` of the alert, as produced by the ZAP rule.

    Returns:
        True when the likely comment contains an SPDX-License-Identifier header,
        False otherwise.
    """
    if otherinfo is None:
        return False
    return _LICENSE_HEADER_COMMENT_PATTERN.search(otherinfo) is not None


# ZAP's "Content Security Policy (CSP) Header Not Set" rule (passive scanner 10038,
# ContentSecurityPolicyMissingScanRule) only reports HTML responses missing the CSP header at
# the default threshold. Active scanners probe a URL with many HTTP methods (OPTIONS, TRACE,
# PUT, PATCH, DELETE, WebDAV methods, and POST): an API endpoint answers those probes with a
# framework HTML error page (e.g. 404/405) that lacks the CSP header, and the passive rule
# flags each probe response. Those non-document probes are false positives. Browsers render
# HTML documents for GET navigations and POST form submissions, but rule 10038's report
# payload carries no status code, evidence, param or attack to distinguish a genuine form
# submission from an active-scanner POST probe, so POST responses are suppressed as well.
# HEAD carries no body but is retained conservatively alongside GET.
_BROWSER_DOCUMENT_HTTP_METHODS = frozenset({"GET", "HEAD"})


def is_non_document_http_method(method: str | None) -> bool:
    """Whether the alert instance's HTTP method is not a browser document request method.

    Args:
        method: The raw ``method`` of the alert instance, as produced by the ZAP rule.

    Returns:
        True when the method is an HTTP method other than GET and HEAD (e.g. POST, OPTIONS,
        TRACE, PUT, PATCH, DELETE), False otherwise.
    """
    if method is None or method.strip() == "":
        return False
    return method.strip().upper() not in _BROWSER_DOCUMENT_HTTP_METHODS


def _build_technical_detail(
    title: str,
    target: str,
    header: str,
    method: str,
    uri: str,
    param: str,
    attack: str,
    evidence: str,
) -> str:
    """Build the technical detail markdown content."""
    if "header not set" in title.lower():
        technical_detail = f"{title} at {uri}"
    else:
        technical_detail = f"""{header}

* Target: {target}

```http
{method} {uri}
{param}
{attack}
{evidence}
```
    """

    return technical_detail


def _compute_dna(
    vulnerability_title: str,
    vuln_location: vuln_mixin.VulnerabilityLocation | None,
    param: str,
) -> str | None:
    """Compute a deterministic, debuggable DNA representation for a vulnerability.

    Args:
        vulnerability_title: The title of the vulnerability.
        vuln_location: The location of the vulnerability.
        param: params of vulnerability

    Returns:
        A deterministic JSON representation of the vulnerability DNA.
    """
    if vuln_location is None:
        return None

    dna_data: dict[str, Any] = {"title": vulnerability_title, "param": param}

    location_dict: dict[str, Any] = vuln_location.to_dict()
    dna_data["location"] = location_dict

    return json.dumps(dna_data, sort_keys=True)


@dataclasses.dataclass
class Vulnerability:
    """Vulnerability dataclass to pass to the emit method."""

    entry: kb.Entry
    technical_detail: str
    risk_rating: vuln_mixin.RiskRating
    vulnerability_location: vuln_mixin.VulnerabilityLocation
    dna: str


def parse_results(results: dict[str, Any], scope_urls_regex: str | None = None):
    """Parses JSON generated Zap results and yield vulnerability entries.

    Args:
        results: Parsed JSON output.

    Yields:
        Vulnerability entry.
    """
    for site in results.get("site", []):
        target = site.get("@name")
        if scope_urls_regex is not None and re.match(scope_urls_regex, target) is None:
            continue

        host = site.get("@host")
        for alert in site.get("alerts"):
            title = alert.get("name")
            if title == COOKIE_SLACK_DETECTOR_TITLE and is_third_party_analytics_cookie(
                otherinfo=alert.get("otherinfo")
            ):
                continue

            if title == PROXY_DISCLOSURE_TITLE and is_origin_banner_reported_as_proxy(
                otherinfo=alert.get("otherinfo")
            ):
                continue

            if title == SUSPICIOUS_COMMENTS_TITLE and (
                is_url_reference_comment(otherinfo=alert.get("otherinfo"))
                or is_license_header_comment(otherinfo=alert.get("otherinfo"))
            ):
                continue

            instances = alert.get("instances", [])
            big_redirect_small_instances: set[int] = set()
            if title == BIG_REDIRECT_TITLE:
                size_pairs = parse_big_redirect_size_pairs(alert.get("otherinfo"))
                if len(size_pairs) == len(instances):
                    big_redirect_small_instances = {
                        index
                        for index, (predicted_size, body_length) in enumerate(
                            size_pairs
                        )
                        if is_small_redirect_body(
                            predicted_size=predicted_size, body_length=body_length
                        )
                    }

            description = md(alert.get("desc"))
            recommendation = md(alert.get("solution"))
            technical_detail_header = md(alert.get("otherinfo"))
            risk_rating_id = int(alert.get("riskcode"))
            confidence_id = int(alert.get("confidence"))
            references = {
                r: r
                for r in alert.get("reference").replace("<p>", "").split("</p>")
                if r != ""
            }
            cweid = alert.get("cweid")
            references[f"cwe-{cweid}"] = (
                f"https://nvd.nist.gov/vuln/detail/{cweid}.html"
            )
            for instance_index, instance in enumerate(instances):
                uri = instance.get("uri")
                method = instance.get("method")
                param = instance.get("param")
                attack = instance.get("attack")
                evidence = instance.get("evidence")

                if title == RELATIVE_PATH_CONFUSION_TITLE and is_html_document_response(
                    otherinfo=alert.get("otherinfo")
                ):
                    continue

                if title == CSP_HEADER_NOT_SET_TITLE and is_non_document_http_method(
                    method=method
                ):
                    continue

                if title == NON_STORABLE_CONTENT_TITLE and is_rate_limit_response(
                    evidence=evidence
                ):
                    continue

                if title == TIMESTAMP_DISCLOSURE_UNIX_TITLE and is_future_timestamp(
                    evidence=evidence
                ):
                    continue

                if title == TIMESTAMP_DISCLOSURE_UNIX_TITLE and is_js_bundle_uri(
                    uri=uri
                ):
                    continue

                if (
                    title == USER_AGENT_FUZZER_TITLE
                    and is_user_agent_fuzz_without_response_difference(
                        otherinfo=alert.get("otherinfo"), evidence=evidence
                    )
                ):
                    continue

                if (
                    title == SERVER_VERSION_INFO_LEAK_TITLE
                    and is_versionless_server_banner(evidence=evidence)
                ):
                    continue

                if (
                    title == X_CONTENT_TYPE_OPTIONS_MISSING_TITLE
                    and is_vercel_security_challenge_static_asset(uri=uri)
                ):
                    continue

                if title == INTEGER_OVERFLOW_TITLE and is_http_500_response(
                    evidence=evidence
                ):
                    continue

                if (
                    results.get("@version") == "2.15.0"
                    and title == CORS_HEADER_TITLE
                    and risk_rating_id == 0
                    and is_cors_header_without_acao_evidence(evidence=evidence)
                ):
                    continue

                if (
                    results.get("@version") == "2.15.0"
                    and title == CROSS_ORIGIN_RESOURCE_POLICY_TITLE
                    and is_missing_corp_header(evidence=evidence)
                ):
                    continue

                if (
                    results.get("@version") == "2.15.0"
                    and title == CROSS_ORIGIN_OPENER_POLICY_TITLE
                    and is_valid_coop_directive(evidence=evidence)
                ):
                    continue

                if title.startswith(INFORMATION_IN_STORAGE_TITLE_PREFIX) and (
                    is_hotjar_analytics_storage_key(param=param)
                    or is_null_placeholder_storage_value(
                        otherinfo=alert.get("otherinfo"), param=param
                    )
                ):
                    continue

                if title == RETRIEVED_FROM_CACHE_TITLE and is_public_cdn_cache_hit(
                    evidence=evidence
                ):
                    continue

                if title == DANGEROUS_JS_FUNCTIONS_TITLE and is_js_bundle_uri(uri=uri):
                    continue

                # Permissions-Policy is a document policy applied to the page (top-level
                # document or iframe), not to a script subresource. Flagging its absence
                # on a standalone JavaScript bundle is a false positive.
                if (
                    title == PERMISSIONS_POLICY_HEADER_NOT_SET_TITLE
                    and is_js_bundle_uri(uri=uri)
                ):
                    continue

                if (
                    title == HTTPS_CONTENT_AVAILABLE_VIA_HTTP_TITLE
                    and is_incapsula_waf_resource(uri=uri)
                ):
                    continue

                if (
                    title == STRICT_TRANSPORT_SECURITY_HEADER_NOT_SET_TITLE
                    and is_cloudflare_challenge_platform_uri(uri=uri)
                ):
                    continue

                if (
                    title == BIG_REDIRECT_TITLE
                    and instance_index in big_redirect_small_instances
                ):
                    continue

                technical_detail = _build_technical_detail(
                    title=title,
                    target=target,
                    header=technical_detail_header,
                    uri=uri,
                    method=method,
                    param=param,
                    attack=attack,
                    evidence=evidence,
                )
                vuln_location = vuln_mixin.VulnerabilityLocation(
                    asset=domain_name.DomainName(name=host),
                    metadata=[
                        vuln_mixin.VulnerabilityLocationMetadata(
                            metadata_type=vuln_mixin.MetadataType.URL, value=uri
                        )
                    ],
                )
                dna = _compute_dna(
                    vulnerability_title=title,
                    vuln_location=vuln_location,
                    param=param,
                )
                yield Vulnerability(
                    entry=kb.Entry(
                        title=title,
                        risk_rating=_map_risk_rating(
                            risk_rating_id, confidence_id
                        ).value,
                        short_description=description,
                        description=description,
                        recommendation=recommendation,
                        references=references,
                        security_issue=True,
                        privacy_issue=False,
                        has_public_exploit=False,
                        targeted_by_malware=False,
                        targeted_by_ransomware=False,
                        targeted_by_nation_state=False,
                        cvss_v3_vector="",
                    ),
                    technical_detail=technical_detail,
                    risk_rating=_map_risk_rating(risk_rating_id, confidence_id),
                    vulnerability_location=vuln_location,
                    dna=dna,
                )
