"""Unit tests for result parser."""

import json
import pathlib
import time

import pytest
from ostorlab.agent.mixins import agent_report_vulnerability_mixin as vuln_mixin

from agent import result_parser


def testParseResults_always_yieldsValidVulnerabilities():
    """Test proper parsing of Zap JSON output."""
    with (pathlib.Path(__file__).parent / "zap-test-output.json").open(
        "r", encoding="utf-8"
    ) as o:
        results = json.load(o)
        vulnz = list(result_parser.parse_results(results))
        assert len(vulnz) == 216
        parsed_vulnz = [
            v for v in vulnz if v.entry.title == "Absence of Anti-CSRF Tokens"
        ]
        assert len(parsed_vulnz) == 11
        assert parsed_vulnz[0].risk_rating.name == "POTENTIALLY"
        assert (
            "http://projects.webappsec.org/Cross-Site-Request-Forgery"
            in parsed_vulnz[0].entry.references
        )
        assert "Phase: Architecture and Design" in parsed_vulnz[0].entry.recommendation
        assert (
            'action="/search" method="GET" role="search">'
            in parsed_vulnz[0].technical_detail
        )
        assert parsed_vulnz[0].risk_rating == vuln_mixin.RiskRating.POTENTIALLY


def testParseResults_whenMissingHeader_yieldsValidVulnerabilities(
    zap_missing_headers_output: json,
) -> None:
    """Test proper parsing of Zap JSON output, case when missing header vulnerability."""
    vulnz = list(result_parser.parse_results(zap_missing_headers_output))

    assert len(vulnz) == 23
    assert (
        vulnz[0].technical_detail
        == "Strict-Transport-Security Header Not Set at https://www.google.com/default"
    )


def testIsHtmlDocumentResponse_whenTextHtmlContentType_shouldReturnTrue() -> None:
    """Test detection of an explicitly served HTML document in the rule's other info."""
    otherinfo = (
        "No <base> tag was specified in the HTML <head> tag to define the location "
        'for relative URLs.\n\nA Content Type of "text/html" was specified. If the '
        "web browser is employing strict parsing rules, this will prevent cross-content "
        "attacks from succeeding."
    )
    assert result_parser.is_html_document_response(otherinfo) is True


def testIsHtmlDocumentResponse_whenNoContentType_shouldReturnFalse() -> None:
    """Test that a missing content type is not treated as an HTML document response."""
    otherinfo = (
        "No <base> tag was specified in the HTML <head> tag to define the location "
        "for relative URLs.\n\nNo Content Type was specified, so Quirks Mode is not "
        "required to exploit the vulnerability in the web browser."
    )
    assert result_parser.is_html_document_response(otherinfo) is False
    assert result_parser.is_html_document_response(None) is False
    assert result_parser.is_html_document_response("") is False


def testParseResults_whenRelativePathConfusionServesHtml_shouldSuppressHtmlDocuments() -> (
    None
):
    """Test that a text/html Relative Path Confusion alert is suppressed while a cross-content one is reported."""
    with (
        pathlib.Path(__file__).parent / "zap-relative-path-confusion-html-output.json"
    ).open("r", encoding="utf-8") as o:
        results = json.load(o)
        vulnz = list(result_parser.parse_results(results))
        assert len(vulnz) == 1
        assert vulnz[0].entry.title == "Relative Path Confusion"
        assert "No Content Type was specified" in vulnz[0].technical_detail


def testIsRateLimitResponse_when429Evidence_shouldReturnTrue() -> None:
    """Test detection of an HTTP 429 (rate-limit) status code in the alert evidence."""
    assert result_parser.is_rate_limit_response("429") is True


def testIsRateLimitResponse_whenOtherEvidence_shouldReturnFalse() -> None:
    """Test that non-rate-limit evidence is not treated as a rate-limit response."""
    assert result_parser.is_rate_limit_response("no-store") is False
    assert result_parser.is_rate_limit_response("private") is False
    assert result_parser.is_rate_limit_response("Authorization:") is False
    assert result_parser.is_rate_limit_response("500") is False
    assert result_parser.is_rate_limit_response(None) is False
    assert result_parser.is_rate_limit_response("") is False


def testParseResults_whenNonStorableRateLimit_shouldSuppressRateLimitResponses() -> (
    None
):
    """Test that a rate-limit Non-Storable Content alert is suppressed while a genuine one is reported."""
    with (
        pathlib.Path(__file__).parent / "zap-non-storable-rate-limit-output.json"
    ).open("r", encoding="utf-8") as o:
        results = json.load(o)
        vulnz = list(result_parser.parse_results(results))
        assert len(vulnz) == 1
        assert vulnz[0].entry.title == "Non-Storable Content"
        assert "no-store" in vulnz[0].technical_detail


def testIsThirdPartyAnalyticsCookie_whenHotjarAnalyticsCookie_shouldReturnTrue() -> (
    None
):
    """Test detection of a Hotjar analytics cookie in the rule's session-destroyed extra info."""
    otherinfo = (
        "Dropping this cookie appears to have invalidated the session: "
        "[_hjSessionUser_2738795] A follow-on request with all original cookies still had "
        "a different response than the original request."
    )
    assert result_parser.is_third_party_analytics_cookie(otherinfo) is True
    assert (
        result_parser.is_third_party_analytics_cookie(
            "Dropping this cookie appears to have invalidated the session: "
            "[_hjSession_12345] A follow-on request with all original cookies still had "
            "a different response than the original request."
        )
        is True
    )


def testIsThirdPartyAnalyticsCookie_whenSessionCookie_shouldReturnFalse() -> None:
    """Test that an application session cookie is not treated as a Hotjar analytics cookie."""
    otherinfo = (
        "Dropping this cookie appears to have invalidated the session: [JSESSIONID] "
        "A follow-on request with all original cookies still had a different response "
        "than the original request."
    )
    assert result_parser.is_third_party_analytics_cookie(otherinfo) is False
    assert result_parser.is_third_party_analytics_cookie(None) is False
    assert result_parser.is_third_party_analytics_cookie("") is False
    assert result_parser.is_third_party_analytics_cookie("no cookie here") is False


def testIsUserAgentFuzzWithoutResponseDifference_whenNoDifferenceStored_shouldReturnTrue() -> (
    None
):
    """Test detection of a User Agent Fuzzer alert that records no response difference."""
    assert result_parser.is_user_agent_fuzz_without_response_difference("", "") is True
    assert (
        result_parser.is_user_agent_fuzz_without_response_difference(None, None) is True
    )
    assert (
        result_parser.is_user_agent_fuzz_without_response_difference("", None) is True
    )


def testIsUserAgentFuzzWithoutResponseDifference_whenDifferenceStored_shouldReturnFalse() -> (
    None
):
    """Test that a User Agent Fuzzer alert that demonstrates a response difference is not suppressed."""
    otherinfo = "A response difference was observed for the fuzzed User-Agent."
    evidence = (
        "The response status code changed from 200 to 429 and the response body "
        "hash differed from the original response."
    )
    assert (
        result_parser.is_user_agent_fuzz_without_response_difference(
            otherinfo, evidence
        )
        is False
    )
    assert (
        result_parser.is_user_agent_fuzz_without_response_difference(otherinfo, "")
        is False
    )
    assert (
        result_parser.is_user_agent_fuzz_without_response_difference("", evidence)
        is False
    )


def testParseResults_whenUserAgentFuzzerWithoutResponseDifference_shouldSuppress() -> (
    None
):
    """Test that a User Agent Fuzzer alert storing no response difference is suppressed while one demonstrating a difference is reported."""
    with (pathlib.Path(__file__).parent / "zap-user-agent-fuzzer-output.json").open(
        "r", encoding="utf-8"
    ) as o:
        results = json.load(o)
        vulnz = list(result_parser.parse_results(results))
        assert len(vulnz) == 1
        assert vulnz[0].entry.title == "User Agent Fuzzer"
        assert "Googlebot" in vulnz[0].technical_detail
        assert (
            "Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.0)"
            not in vulnz[0].technical_detail
        )


def testParseResults_whenCookieSlackFlagsHotjarCookie_shouldSuppressAnalyticsCookie() -> (
    None
):
    """Test that a Hotjar analytics cookie Cookie Slack Detector alert is suppressed while a genuine one is reported."""
    with (pathlib.Path(__file__).parent / "zap-cookie-slack-hotjar-output.json").open(
        "r", encoding="utf-8"
    ) as o:
        results = json.load(o)
        vulnz = list(result_parser.parse_results(results))
        assert len(vulnz) == 1
        assert vulnz[0].entry.title == "Cookie Slack Detector"
        assert "JSESSIONID" in vulnz[0].technical_detail


def testIsFutureTimestamp_whenFutureEpoch_shouldReturnTrue() -> None:
    """Test detection of an evidence value that parses to a future Unix timestamp."""
    future = int(time.time()) + 10_000_000
    assert result_parser.is_future_timestamp(str(future)) is True


def testIsFutureTimestamp_whenPastOrInvalid_shouldReturnFalse() -> None:
    """Test that past and non-numeric evidence is not treated as a future timestamp."""
    past = int(time.time()) - 10_000_000
    assert result_parser.is_future_timestamp(str(past)) is False
    assert result_parser.is_future_timestamp("1704114087") is False
    assert result_parser.is_future_timestamp(None) is False
    assert result_parser.is_future_timestamp("") is False
    assert result_parser.is_future_timestamp("not-a-timestamp") is False
    assert result_parser.is_future_timestamp("123") is False


def testParseResults_whenTimestampDisclosureResolvesToFuture_shouldSuppressFutureTimestamps() -> (
    None
):
    """Test that a future-dated Timestamp Disclosure - Unix alert is suppressed while a past-dated one is reported."""
    with (
        pathlib.Path(__file__).parent / "zap-timestamp-disclosure-future-output.json"
    ).open("r", encoding="utf-8") as o:
        results = json.load(o)

    future_instance = results["site"][0]["alerts"][0]["instances"][0]
    future_instance["evidence"] = str(int(time.time()) + 10_000_000)
    vulnz = list(result_parser.parse_results(results))
    assert len(vulnz) == 1
    assert vulnz[0].entry.title == "Timestamp Disclosure - Unix"
    assert "1704114087" in vulnz[0].technical_detail


def testIsOriginBannerReportedAsProxy_whenSameBanner_shouldReturnTrue() -> None:
    """Test detection of the origin's own banner being listed as an intermediate proxy."""
    otherinfo = (
        "Using the TRACE, OPTIONS, and TRACK methods, the following proxy servers have been "
        "identified between ZAP and the application/web server:\n"
        "- AMEX\n"
        "\n"
        "The following web/application server has been identified:\n"
        "- AMEX\n"
    )
    assert result_parser.is_origin_banner_reported_as_proxy(otherinfo) is True


def testIsOriginBannerReportedAsProxy_whenDistinctProxy_shouldReturnFalse() -> None:
    """Test that a genuine intermediate proxy with a distinct banner is not suppressed."""
    otherinfo = (
        "Using the TRACE, OPTIONS, and TRACK methods, the following proxy servers have been "
        "identified between ZAP and the application/web server:\n"
        "- nginx/1.22\n"
        "\n"
        "The following web/application server has been identified:\n"
        "- Apache/2.4.58\n"
    )
    assert result_parser.is_origin_banner_reported_as_proxy(otherinfo) is False
    assert result_parser.is_origin_banner_reported_as_proxy(None) is False
    assert result_parser.is_origin_banner_reported_as_proxy("") is False


def testIsOriginBannerReportedAsProxy_whenPartialMatch_shouldReturnFalse() -> None:
    """Test that a real proxy mixed with the origin banner is still reported."""
    otherinfo = (
        "Using the TRACE, OPTIONS, and TRACK methods, the following proxy servers have been "
        "identified between ZAP and the application/web server:\n"
        "- AMEX\n"
        "- nginx/1.22\n"
        "\n"
        "The following web/application server has been identified:\n"
        "- AMEX\n"
    )
    assert result_parser.is_origin_banner_reported_as_proxy(otherinfo) is False


def testIsOriginBannerReportedAsProxy_whenSilentProxy_shouldReturnFalse() -> None:
    """Test that a 'silent' proxy keeps the alert reported even when the banner matches."""
    otherinfo = (
        "Using the TRACE, OPTIONS, and TRACK methods, the following proxy servers have been "
        "identified between ZAP and the application/web server:\n"
        "- AMEX\n"
        "\n"
        "The following web/application server has been identified:\n"
        "- AMEX\n"
        "\n"
        "The following 'silent' proxy servers were identified. Due to their behaviour, it is "
        "not known at which point in the network topology these proxy servers reside:\n"
        "- Citrix NetScaler\n"
    )
    assert result_parser.is_origin_banner_reported_as_proxy(otherinfo) is False


def testParseResults_whenProxyDisclosureShowsOriginBanner_shouldSuppressOriginBanner() -> (
    None
):
    """Test that an origin-banner Proxy Disclosure alert is suppressed while a genuine one is reported."""
    with (
        pathlib.Path(__file__).parent / "zap-proxy-disclosure-origin-banner-output.json"
    ).open("r", encoding="utf-8") as o:
        results = json.load(o)
        vulnz = list(result_parser.parse_results(results))
        assert len(vulnz) == 1
        assert vulnz[0].entry.title == "Proxy Disclosure"
        assert "Apache/2.4.58" in vulnz[0].technical_detail


def testIsVersionlessServerBanner_whenAmazonS3Banner_shouldReturnTrue() -> None:
    """Test that a Server banner with an embedded digit but no version token is detected."""
    assert result_parser.is_versionless_server_banner("AmazonS3") is True


def testIsVersionlessServerBanner_whenVersionedBanner_shouldReturnFalse() -> None:
    """Test that banners carrying a separated numeric version token are not versionless."""
    assert result_parser.is_versionless_server_banner("Apache/2.4.1 (Unix)") is False
    assert result_parser.is_versionless_server_banner("nginx/1.18.0") is False
    assert result_parser.is_versionless_server_banner("Microsoft-IIS/10.0") is False
    assert result_parser.is_versionless_server_banner("OFE/0.1") is False
    assert (
        result_parser.is_versionless_server_banner("Jetty(9.4.39.v20210325)") is False
    )
    assert result_parser.is_versionless_server_banner("Jetty(11.0.15)") is False
    assert result_parser.is_versionless_server_banner("Apache/2.4.x") is False
    assert (
        result_parser.is_versionless_server_banner("Oracle-Application-Server-11g")
        is False
    )
    assert result_parser.is_versionless_server_banner(None) is False
    assert result_parser.is_versionless_server_banner("") is False


def testParseResults_whenServerBannerVersionless_shouldSuppressVersionLeak() -> None:
    """Test that a versionless Server banner alert is suppressed while a genuine version leak is reported."""
    with (pathlib.Path(__file__).parent / "zap-server-version-banner-output.json").open(
        "r", encoding="utf-8"
    ) as o:
        results = json.load(o)
        vulnz = list(result_parser.parse_results(results))
        assert len(vulnz) == 1
        assert (
            vulnz[0].entry.title
            == 'Server Leaks Version Information via "Server" HTTP Response Header Field'
        )
        assert "Apache/2.4.1" in vulnz[0].technical_detail


def testIsVercelSecurityChallengeStaticAsset_whenChallengePath_shouldReturnTrue() -> (
    None
):
    """Test detection of a Vercel platform security-challenge static asset path."""
    assert (
        result_parser.is_vercel_security_challenge_static_asset(
            "https://admin.dynamify.com/.well-known/vercel/security/static/challenge.v2.min.js"
        )
        is True
    )
    assert (
        result_parser.is_vercel_security_challenge_static_asset(
            "https://admin.dynamify.com/.well-known/vercel/security/static/challenge.v2.js"
        )
        is True
    )


def testIsVercelSecurityChallengeStaticAsset_whenOtherPath_shouldReturnFalse() -> None:
    """Test that a genuine application page is not treated as a Vercel security-challenge static asset."""
    assert (
        result_parser.is_vercel_security_challenge_static_asset(
            "https://admin.dynamify.com/"
        )
        is False
    )
    assert (
        result_parser.is_vercel_security_challenge_static_asset(
            "https://admin.dynamify.com/dashboard"
        )
        is False
    )
    assert result_parser.is_vercel_security_challenge_static_asset(None) is False
    assert result_parser.is_vercel_security_challenge_static_asset("") is False


def testParseResults_whenXContentTypeOptionsOnVercelStatic_shouldSuppressStaticAsset() -> (
    None
):
    """Test that an X-Content-Type-Options alert on a Vercel security-challenge static asset is suppressed while a genuine page is reported."""
    with (
        pathlib.Path(__file__).parent
        / "zap-x-content-type-options-vercel-static-output.json"
    ).open("r", encoding="utf-8") as o:
        results = json.load(o)
        vulnz = list(result_parser.parse_results(results))
        assert len(vulnz) == 1
        assert vulnz[0].entry.title == "X-Content-Type-Options Header Missing"
        assert "https://admin.dynamify.com/" in vulnz[0].technical_detail
        assert "challenge.v2.min.js" not in vulnz[0].technical_detail


def testIsVercelSecurityChallengeStaticAsset_whenNestedOrDifferentCasePath_shouldReturnFalse() -> (
    None
):
    """Only the exact Vercel root path identifies a platform challenge asset."""
    assert (
        result_parser.is_vercel_security_challenge_static_asset(
            "https://example.com/static/.well-known/vercel/security/static/app.js"
        )
        is False
    )
    assert (
        result_parser.is_vercel_security_challenge_static_asset(
            "https://example.com/.WELL-KNOWN/vercel/security/static/app.js"
        )
        is False
    )


def testIsHttp500Response_when500StatusLine_shouldReturnTrue() -> None:
    """Test detection of an HTTP 500 server-error response status line in the alert evidence."""
    assert (
        result_parser.is_http_500_response("HTTP/1.1 500 Internal Server Error") is True
    )
    assert result_parser.is_http_500_response("HTTP/1.0 500 Server Error") is True
    assert (
        result_parser.is_http_500_response("HTTP/2 500 Internal Server Error") is True
    )


def testIsHttp500Response_whenOtherStatus_shouldReturnFalse() -> None:
    """Test that non-500 evidence is not treated as a server-error response status line."""
    assert result_parser.is_http_500_response("HTTP/1.1 200 OK") is False
    assert result_parser.is_http_500_response("HTTP/1.1 429 Too Many Requests") is False
    assert result_parser.is_http_500_response("no-store") is False
    assert result_parser.is_http_500_response("500") is False
    assert result_parser.is_http_500_response("") is False
    assert result_parser.is_http_500_response(None) is False


def testParseResults_whenIntegerOverflowHttp500_shouldSuppressServerErrors() -> None:
    """Test that an Integer Overflow Error alert on an HTTP 500 response is suppressed while a non-500 one is reported."""
    with (pathlib.Path(__file__).parent / "zap-integer-overflow-500-output.json").open(
        "r", encoding="utf-8"
    ) as o:
        results = json.load(o)
        vulnz = list(result_parser.parse_results(results))
        assert len(vulnz) == 1
        assert vulnz[0].entry.title == "Integer Overflow Error"
        assert "HTTP/1.1 200 OK" in vulnz[0].technical_detail
        assert "HTTP/1.1 500 Internal Server Error" not in vulnz[0].technical_detail


def testIsCorsHeaderWithoutAcaoEvidence_whenEmptyEvidence_shouldReturnTrue() -> None:
    """Test detection of a CORS Header alert that records no observed ACAO response header."""
    assert result_parser.is_cors_header_without_acao_evidence("") is True
    assert result_parser.is_cors_header_without_acao_evidence(None) is True


def testIsCorsHeaderWithoutAcaoEvidence_whenAcaoRecorded_shouldReturnFalse() -> None:
    """Test that a CORS Header alert that records an ACAO response header is not suppressed."""
    assert (
        result_parser.is_cors_header_without_acao_evidence(
            "Access-Control-Allow-Origin: *"
        )
        is False
    )
    assert (
        result_parser.is_cors_header_without_acao_evidence(
            "Access-Control-Allow-Origin: https://partner.example.com"
        )
        is False
    )


def testParseResults_whenCorsHeaderWithoutAcaoEvidence_shouldSuppress() -> None:
    """Test that a CORS Header alert with no observed ACAO response header is suppressed while one recording the ACAO header is reported."""
    with (pathlib.Path(__file__).parent / "zap-cors-header-no-acao-output.json").open(
        "r", encoding="utf-8"
    ) as o:
        results = json.load(o)
        vulnz = list(result_parser.parse_results(results))
        assert len(vulnz) == 1
        assert vulnz[0].entry.title == "CORS Header"
        assert "Access-Control-Allow-Origin: https://partner.example.com" in (
            vulnz[0].technical_detail
        )
        assert "EO2MzscG" in vulnz[0].technical_detail


def testIsMissingCorpHeader_whenHeaderAbsent_shouldReturnTrue() -> None:
    """Test detection of a CORP alert whose evidence is empty (header absent)."""
    assert result_parser.is_missing_corp_header("") is True
    assert result_parser.is_missing_corp_header(None) is True


def testIsMissingCorpHeader_whenHeaderValueRecorded_shouldReturnFalse() -> None:
    """Test that a CORP alert recording an invalid header value is not suppressed."""
    assert result_parser.is_missing_corp_header("same-site") is False
    assert result_parser.is_missing_corp_header("same-origin") is False
    assert result_parser.is_missing_corp_header("cross-origin") is False


def testParseResults_whenCorpHeaderAbsent_shouldSuppressMissingHeader() -> None:
    """Test that a missing CORP header alert is suppressed while a present-but-invalid one is reported."""
    with (pathlib.Path(__file__).parent / "zap-corp-header-missing-output.json").open(
        "r", encoding="utf-8"
    ) as o:
        results = json.load(o)
        vulnz = list(result_parser.parse_results(results))
        assert len(vulnz) == 1
        assert (
            vulnz[0].entry.title
            == "Cross-Origin-Resource-Policy Header Missing or Invalid"
        )
        assert "same-site" in vulnz[0].technical_detail
        assert (
            "GET https://api.ostorlab.co\nCross-Origin-Resource-Policy\n\n\n"
            not in vulnz[0].technical_detail
        )


@pytest.mark.parametrize("version", ["2.16.0", "2.17.0", None])
def testParseResults_whenCorpEvidenceIsEmptyOnOtherVersions_preservesAlerts(
    version: str | None,
) -> None:
    """Only verified ZAP versions suppress empty CORP evidence."""
    with (pathlib.Path(__file__).parent / "zap-corp-header-missing-output.json").open(
        "r", encoding="utf-8"
    ) as report:
        results = json.load(report)
    if version is None:
        results.pop("@version")
    else:
        results["@version"] = version

    findings = list(result_parser.parse_results(results))

    assert len(findings) == 2
    assert all(
        finding.entry.title == "Cross-Origin-Resource-Policy Header Missing or Invalid"
        for finding in findings
    )
    assert any("same-site" in finding.technical_detail for finding in findings)


def testIsValidCoopDirective_whenValidDirective_shouldReturnTrue() -> None:
    """Test detection of a legal isolating Cross-Origin-Opener-Policy directive."""
    assert result_parser.is_valid_coop_directive("same-origin") is True
    assert result_parser.is_valid_coop_directive("same-origin-allow-popups") is True
    assert result_parser.is_valid_coop_directive(" noopener-allow-popups ") is True


def testIsValidCoopDirective_whenOptOutOrInvalid_shouldReturnFalse() -> None:
    """Test that the default opt-out, wrong-case and unrecognised COOP values report."""
    assert result_parser.is_valid_coop_directive("unsafe-none") is False
    assert result_parser.is_valid_coop_directive("bogus-directive") is False
    assert result_parser.is_valid_coop_directive("Same-Origin-Allow-Popups") is False
    assert result_parser.is_valid_coop_directive("SAME-ORIGIN") is False
    assert result_parser.is_valid_coop_directive("") is False
    assert result_parser.is_valid_coop_directive(None) is False


def testParseResults_whenCoopHeaderHasValidDirective_shouldSuppressValidDirective() -> (
    None
):
    """Test that a COOP alert carrying a valid directive is suppressed while an invalid one is reported."""
    with (pathlib.Path(__file__).parent / "zap-coop-valid-directive-output.json").open(
        "r", encoding="utf-8"
    ) as o:
        results = json.load(o)
        vulnz = list(result_parser.parse_results(results))
        assert len(vulnz) == 1
        assert (
            vulnz[0].entry.title
            == "Cross-Origin-Opener-Policy Header Missing or Invalid"
        )
        assert "bogus-directive" in vulnz[0].technical_detail
        assert "same-origin-allow-popups" not in vulnz[0].technical_detail


@pytest.mark.parametrize("version", ["2.16.0", "2.17.0", None])
def testParseResults_whenCoopValidDirectiveOnOtherVersions_preservesAlerts(
    version: str | None,
) -> None:
    """Only verified ZAP versions suppress valid COOP directives."""
    with (pathlib.Path(__file__).parent / "zap-coop-valid-directive-output.json").open(
        "r", encoding="utf-8"
    ) as report:
        results = json.load(report)
    if version is None:
        results.pop("@version")
    else:
        results["@version"] = version

    findings = list(result_parser.parse_results(results))

    assert len(findings) == 2
    assert all(
        finding.entry.title == "Cross-Origin-Opener-Policy Header Missing or Invalid"
        for finding in findings
    )
    assert any(
        "same-origin-allow-popups" in finding.technical_detail for finding in findings
    )


def testIsHotjarAnalyticsStorageKey_whenHotjarKey_shouldReturnTrue() -> None:
    """Test detection of a Hotjar analytics identifier as a browser-storage key."""
    assert result_parser.is_hotjar_analytics_storage_key("hjActiveViewportIds") is True
    assert result_parser.is_hotjar_analytics_storage_key("hjViewportId") is True
    assert (
        result_parser.is_hotjar_analytics_storage_key("_hjSessionUser_2738795") is True
    )
    assert result_parser.is_hotjar_analytics_storage_key("_hjLocalStorageTest") is True


def testIsHotjarAnalyticsStorageKey_whenOtherKey_shouldReturnFalse() -> None:
    """Test that an application storage key is not treated as a Hotjar analytics identifier."""
    assert result_parser.is_hotjar_analytics_storage_key("appSessionToken") is False
    assert result_parser.is_hotjar_analytics_storage_key("access_token") is False
    assert result_parser.is_hotjar_analytics_storage_key(None) is False
    assert result_parser.is_hotjar_analytics_storage_key("") is False


def testIsNullPlaceholderStorageValue_whenNullValue_shouldReturnTrue() -> None:
    """Test detection of a literal ``null`` value in the rule's extra info."""
    otherinfo = (
        'The following data (key=value) was set: loginCredentials="null"\n'
        "Note that this alert will only be raised once for each URL + key."
    )
    assert (
        result_parser.is_null_placeholder_storage_value(otherinfo, "loginCredentials")
        is True
    )
    assert (
        result_parser.is_null_placeholder_storage_value(
            "The following data (key=value) was set: cart=null\n"
            "Note that this alert will only be raised once for each URL + key.",
            "cart",
        )
        is True
    )


def testIsNullPlaceholderStorageValue_whenRealValue_shouldReturnFalse() -> None:
    """Test that a real stored value is not treated as a null placeholder."""
    otherinfo = (
        "The following data (key=value) was set: appSessionToken=a1b2c3d4e5f6g7h8\n"
        "Note that this alert will only be raised once for each URL + key."
    )
    assert (
        result_parser.is_null_placeholder_storage_value(otherinfo, "appSessionToken")
        is False
    )
    assert result_parser.is_null_placeholder_storage_value(None, "key") is False
    assert result_parser.is_null_placeholder_storage_value("", "key") is False


@pytest.mark.parametrize(
    "param,expected",
    [
        ("loginCredentials", True),
        ("appSessionToken", False),
        ("missing", False),
        (None, False),
    ],
)
def testIsNullPlaceholderStorageValue_whenMetadataHasMultipleKeys_matchesInstance(
    param: str | None, expected: bool
) -> None:
    otherinfo = (
        "The following data (key=value) was set: appSessionToken=real-token\n"
        "The following data (key=value) was set: loginCredentials=&quot;null&quot;\n"
    )

    assert result_parser.is_null_placeholder_storage_value(otherinfo, param) is expected


def testParseResults_whenInfoInStorageFlagsHotjarKey_shouldSuppressAnalyticsKey() -> (
    None
):
    """Test that Hotjar and null-placeholder browser-storage alerts are suppressed while a genuine key is reported."""
    with (
        pathlib.Path(__file__).parent / "zap-info-in-storage-hotjar-output.json"
    ).open("r", encoding="utf-8") as o:
        results = json.load(o)
        vulnz = list(result_parser.parse_results(results))
        assert len(vulnz) == 1
        assert (
            vulnz[0].entry.title
            == "Information Disclosure - Information in Browser localStorage"
        )
        assert json.loads(vulnz[0].dna)["param"] == "appSessionToken"


def testParseResults_whenSensitiveStorageHasHotjarKey_shouldRetainFinding() -> None:
    with (
        pathlib.Path(__file__).parent / "zap-info-in-storage-hotjar-output.json"
    ).open("r", encoding="utf-8") as report:
        results = json.load(report)
    alert = results["site"][0]["alerts"][1]
    alert["name"] = (
        "Information Disclosure - Sensitive Information in Browser sessionStorage"
    )
    results["site"][0]["alerts"] = [alert]

    findings = list(result_parser.parse_results(results))

    assert len(findings) == 1
    assert json.loads(findings[0].dna)["param"] == "hjViewportId"


@pytest.mark.parametrize("version", ["2.16.0", "2.17.0", None])
def testParseResults_whenCorsEvidenceIsEmptyOnOtherVersions_preservesAlerts(
    version: str | None,
) -> None:
    """Missing extracted text does not disprove a parsed ACAO header."""
    with (pathlib.Path(__file__).parent / "zap-cors-header-no-acao-output.json").open(
        "r", encoding="utf-8"
    ) as report:
        results = json.load(report)
    if version is None:
        results.pop("@version")
    else:
        results["@version"] = version

    findings = list(result_parser.parse_results(results))

    assert len(findings) == 2


def testIsJsBundleUri_whenJavaScriptBundle_shouldReturnTrue() -> None:
    """Test detection of a standalone JavaScript bundle file in the alert URI."""
    assert (
        result_parser.is_js_bundle_uri(
            "https://app.fourthfrontier.com/js/src_pages_forgotpassword_vue.1792659162333.js"
        )
        is True
    )
    assert (
        result_parser.is_js_bundle_uri("https://example.com/assets/app.js?version=42")
        is True
    )
    assert (
        result_parser.is_js_bundle_uri("https://example.com/assets/vendor.mjs") is True
    )
    assert (
        result_parser.is_js_bundle_uri("https://example.com/server/module.cjs") is True
    )


def testIsJsBundleUri_whenHtmlOrOtherResource_shouldReturnFalse() -> None:
    """Test that an HTML page or a non-JavaScript resource is not treated as a bundle."""
    assert result_parser.is_js_bundle_uri("https://app.fourthfrontier.com/") is False
    assert (
        result_parser.is_js_bundle_uri("https://app.fourthfrontier.com/login") is False
    )
    assert result_parser.is_js_bundle_uri("https://example.com/static/app.css") is False
    assert (
        result_parser.is_js_bundle_uri("https://example.com/static/app.js.map") is False
    )
    assert result_parser.is_js_bundle_uri(None) is False
    assert result_parser.is_js_bundle_uri("") is False


def testParseResults_whenDangerousJsFunctionsTokenInBundle_shouldSuppressBundle() -> (
    None
):
    """Test that a Dangerous JS Functions alert on a bundled JS file is suppressed while an inline-script one is reported."""
    with (
        pathlib.Path(__file__).parent / "zap-dangerous-js-functions-bundle-output.json"
    ).open("r", encoding="utf-8") as o:
        results = json.load(o)
        vulnz = list(result_parser.parse_results(results))
        assert len(vulnz) == 1
        assert vulnz[0].entry.title == "Dangerous JS Functions"
        assert "https://app.fourthfrontier.com/" in vulnz[0].technical_detail
        assert (
            "https://app.fourthfrontier.com/js/src_pages_forgotpassword_vue.1792659162333.js"
            not in vulnz[0].technical_detail
        )


def testIsPublicCdnCacheHit_whenCloudFrontEvidence_shouldReturnTrue() -> None:
    """Test detection of a public CDN (CloudFront) cache hit in the alert evidence."""
    assert result_parser.is_public_cdn_cache_hit("Hit from cloudfront") is True
    assert result_parser.is_public_cdn_cache_hit("Miss from cloudfront") is True
    assert result_parser.is_public_cdn_cache_hit("HIT from CLOUDFRONT") is True


def testIsPublicCdnCacheHit_whenSharedProxyCacheEvidence_shouldReturnFalse() -> None:
    """Test that a genuine shared/proxy cache hit is not treated as a public CDN cache."""
    assert result_parser.is_public_cdn_cache_hit("Age: 5982") is False
    assert result_parser.is_public_cdn_cache_hit("HIT from cache.kolich.local") is False
    assert result_parser.is_public_cdn_cache_hit("") is False
    assert result_parser.is_public_cdn_cache_hit(None) is False


def testParseResults_whenRetrievedFromCacheIsPublicCdn_shouldSuppressCdnCache() -> None:
    """Test that a public CDN cache hit is suppressed while a genuine shared-cache one is reported."""
    with (
        pathlib.Path(__file__).parent / "zap-retrieved-from-cache-cdn-output.json"
    ).open("r", encoding="utf-8") as o:
        results = json.load(o)
        vulnz = list(result_parser.parse_results(results))
        assert len(vulnz) == 1
        assert vulnz[0].entry.title == "Retrieved from Cache"
        assert "Age: 5982" in vulnz[0].technical_detail
        assert "Hit from cloudfront" not in vulnz[0].technical_detail


@pytest.mark.parametrize(
    "uri",
    [
        "https://app.fourthfrontier.com",
        "https://app.fourthfrontier.com/",
        "https://private.example/",
        "https://private.example/?account=alice",
    ],
)
def testParseResults_whenRootMissingCacheControlAndPublicContentUnproven_shouldRetainAlert(
    uri: str,
) -> None:
    """A root URL and empty header evidence do not prove the response is public."""
    fixture = (
        pathlib.Path(__file__).parent / "zap-re-examine-cache-control-root-output.json"
    )
    with fixture.open(encoding="utf-8") as source:
        results = json.load(source)
    results["site"][0]["alerts"][0]["instances"][0]["uri"] = uri

    findings = list(result_parser.parse_results(results))

    assert len(findings) == 2
    assert all(
        finding.entry.title == "Re-examine Cache-control Directives"
        for finding in findings
    )
    assert f"GET {uri}\n" in findings[0].technical_detail
    assert "GET https://app.fourthfrontier.com/account" in findings[1].technical_detail


def testIsUrlReferenceComment_whenBugTrackerUrl_shouldReturnTrue() -> None:
    """Test detection of a suspicious comment that is a public URL reference."""
    reactrouter_otherinfo = (
        "The following pattern was used: \\bBUG\\b and was detected in likely comment: "
        '"//reactrouter.com/en/main/routers/picking-a-router.`}function pr(e){let '
        't=E.useContext(On);return d(t,fr(e)),t}function mr(e){le", see evidence field '
        "for the suspicious comment/snippet."
    )
    webkit_otherinfo = (
        "The following pattern was used: \\bBUGS\\b and was detected in likely comment: "
        '"// See: https://bugs.webkit.org/show_bug.cgi?id=219102", see evidence field '
        "for the suspicious comment/snippet."
    )
    assert result_parser.is_url_reference_comment(reactrouter_otherinfo) is True
    assert result_parser.is_url_reference_comment(webkit_otherinfo) is True
    # Multi-instance variant: "was detected {count} times, the first in likely comment: ...".
    multi_instance_otherinfo = (
        "The following pattern was used: \\bBUG\\b and was detected 2 times, the first "
        'in likely comment: "// See: https://bugs.webkit.org/show_bug.cgi?id=219102", '
        "see evidence field for the suspicious comment/snippet."
    )
    assert result_parser.is_url_reference_comment(multi_instance_otherinfo) is True


def testIsUrlReferenceComment_whenProseComment_shouldReturnFalse() -> None:
    """Test that prose suspicious comments are not treated as URL references."""
    prose_otherinfo = (
        "The following pattern was used: \\bBUG\\b and was detected in likely comment: "
        '"// BUG: hardcoded API key used for the admin backoffice, rotate before '
        'production", see evidence field for the suspicious comment/snippet.'
    )
    assert result_parser.is_url_reference_comment(prose_otherinfo) is False
    assert (
        result_parser.is_url_reference_comment(
            "The following pattern was used: \\bTODO\\b and was detected in likely "
            'comment: "/* TODO: sanitize user input on the settings form */", see '
            "evidence field for the suspicious comment/snippet."
        )
        is False
    )
    # An internal/localhost reference has no dotted public host and still reports.
    assert (
        result_parser.is_url_reference_comment(
            "The following pattern was used: \\bDB\\b and was detected in likely comment: "
            '"// See: http://localhost:5432/backoffice", see evidence field for the '
            "suspicious comment/snippet."
        )
        is False
    )
    assert result_parser.is_url_reference_comment(None) is False
    assert result_parser.is_url_reference_comment("") is False


def testIsUrlReferenceComment_whenDottedInternalHost_shouldReturnFalse() -> None:
    """Test that dotted intranet host names are not treated as public URL references."""
    for host in (
        "app.local",
        "build.lan",
        "service.internal",
        "intranet.corp",
        "printer.home",
        "device.arpa",
        "wiki.intranet",
        "registry.private",
    ):
        otherinfo = (
            "The following pattern was used: \\bBUG\\b and was detected in likely comment: "
            f'"// See: http://{host}/backoffice", see evidence field for the suspicious '
            "comment/snippet."
        )
        assert result_parser.is_url_reference_comment(otherinfo) is False
    # A public host that merely contains an internal-looking label is still public.
    public_otherinfo = (
        "The following pattern was used: \\bBUG\\b and was detected in likely comment: "
        '"// See: https://local.example.com/issues/1", see evidence field for the '
        "suspicious comment/snippet."
    )
    assert result_parser.is_url_reference_comment(public_otherinfo) is True


def testParseResults_whenSuspiciousCommentIsUrlReference_shouldSuppressBugTrackerUrls() -> (
    None
):
    """Test that a suspicious-comments alert on a public URL reference is suppressed while a genuine comment is reported."""
    with (
        pathlib.Path(__file__).parent
        / "zap-suspicious-comments-bug-tracker-output.json"
    ).open("r", encoding="utf-8") as o:
        results = json.load(o)
        vulnz = list(result_parser.parse_results(results))
        assert len(vulnz) == 1
        assert vulnz[0].entry.title == "Information Disclosure - Suspicious Comments"
        assert "// BUG:" in vulnz[0].technical_detail
        assert "bugs.webkit.org" not in vulnz[0].technical_detail
        assert "reactrouter.com" not in vulnz[0].technical_detail


def testIsLicenseHeaderComment_whenSpdxLicenseHeader_shouldReturnTrue() -> None:
    """Test detection of an SPDX license header inside the likely comment."""
    otherinfo = (
        "The following pattern was used: \\bFROM\\b and was detected in likely comment: "
        '"/*\n    {{!\n    Copyright (c) HashiCorp, Inc.\n'
        "    SPDX-License-Identifier: BUSL-1.1\n  ~}}\n  \n"
        '  <PageHeader as |p|>\n    <p.levelLe", see evidence field for the '
        "suspicious comment/snippet."
    )
    assert result_parser.is_license_header_comment(otherinfo) is True
    multi_instance_otherinfo = (
        "The following pattern was used: \\bFROM\\b and was detected 2 times, the first "
        'in likely comment: "/*\n    {{!\n    Copyright (c) HashiCorp, Inc.\n'
        '    SPDX-License-Identifier: BUSL-1.1\n  ~}}", see evidence field for the '
        "suspicious comment/snippet."
    )
    assert result_parser.is_license_header_comment(multi_instance_otherinfo) is True


def testIsLicenseHeaderComment_whenProseComment_shouldReturnFalse() -> None:
    """Test that prose suspicious comments are not treated as license headers."""
    prose_otherinfo = (
        "The following pattern was used: \\bBUG\\b and was detected in likely comment: "
        '"// BUG: hardcoded API key used for the admin backoffice, rotate before '
        'production", see evidence field for the suspicious comment/snippet.'
    )
    assert result_parser.is_license_header_comment(prose_otherinfo) is False
    assert (
        result_parser.is_license_header_comment(
            "The following pattern was used: \\bTODO\\b and was detected in likely "
            'comment: "/* TODO: sanitize user input on the settings form */", see '
            "evidence field for the suspicious comment/snippet."
        )
        is False
    )
    assert result_parser.is_license_header_comment(None) is False
    assert result_parser.is_license_header_comment("") is False


def testParseResults_whenSuspiciousCommentIsLicenseHeader_shouldSuppressSpdxHeaders() -> (
    None
):
    """Test that a suspicious-comments alert on an SPDX license header is suppressed while a genuine comment is reported."""
    with (
        pathlib.Path(__file__).parent
        / "zap-suspicious-comments-license-header-output.json"
    ).open("r", encoding="utf-8") as o:
        results = json.load(o)
        vulnz = list(result_parser.parse_results(results))
        assert len(vulnz) == 1
        assert vulnz[0].entry.title == "Information Disclosure - Suspicious Comments"
        assert "// BUG:" in vulnz[0].technical_detail
        assert "SPDX-License-Identifier" not in vulnz[0].technical_detail
        assert "Valid from" not in vulnz[0].technical_detail


def testIsNonDocumentHttpMethod_whenProbeMethod_shouldReturnTrue() -> None:
    """Test suppression of HTTP methods that are not retained browser document requests."""
    assert result_parser.is_non_document_http_method("POST") is True
    assert result_parser.is_non_document_http_method(" post ") is True
    assert result_parser.is_non_document_http_method("OPTIONS") is True
    assert result_parser.is_non_document_http_method("TRACE") is True
    assert result_parser.is_non_document_http_method("TRACK") is True
    assert result_parser.is_non_document_http_method("PUT") is True
    assert result_parser.is_non_document_http_method("PATCH") is True
    assert result_parser.is_non_document_http_method("DELETE") is True
    assert result_parser.is_non_document_http_method("PROPFIND") is True
    assert result_parser.is_non_document_http_method(" options ") is True


def testIsNonDocumentHttpMethod_whenDocumentMethod_shouldReturnFalse() -> None:
    """Test that retained browser document request methods and missing values are not probes."""
    assert result_parser.is_non_document_http_method("GET") is False
    assert result_parser.is_non_document_http_method("HEAD") is False
    assert result_parser.is_non_document_http_method(None) is False
    assert result_parser.is_non_document_http_method("") is False


def testParseResults_whenCspHeaderNotSetOnProbeMethod_shouldSuppressProbeResponses() -> (
    None
):
    """Test that CSP Header Not Set alerts on non-document method probes are suppressed while the GET page is reported."""
    with (
        pathlib.Path(__file__).parent / "zap-csp-header-not-set-method-output.json"
    ).open("r", encoding="utf-8") as o:
        results = json.load(o)
        vulnz = list(result_parser.parse_results(results))
        assert len(vulnz) == 1
        assert vulnz[0].entry.title == "Content Security Policy (CSP) Header Not Set"
        assert (
            vulnz[0].technical_detail
            == "Content Security Policy (CSP) Header Not Set at https://app.thinkdmarc.com/login"
        )


def testParseResults_whenTimestampDisclosureInJsBundle_shouldSuppressBundleLiteral() -> (
    None
):
    """Test that a timestamp-disclosure alert on a JS bundle literal is suppressed while a page one is reported."""
    with (
        pathlib.Path(__file__).parent / "zap-timestamp-disclosure-js-bundle-output.json"
    ).open("r", encoding="utf-8") as o:
        results = json.load(o)
        vulnz = list(result_parser.parse_results(results))
        assert len(vulnz) == 1
        assert vulnz[0].entry.title == "Timestamp Disclosure - Unix"
        assert "app.fourthfrontier.com/account" in vulnz[0].technical_detail
        assert "assets/index-DIkByiun.js" not in vulnz[0].technical_detail


def testParseResults_whenTimestampDisclosureHasMixedInstances_shouldKeepPageOnly() -> (
    None
):
    """Suppress the bundle instance without dropping its alert's page instance."""
    with (
        pathlib.Path(__file__).parent / "zap-timestamp-disclosure-js-bundle-output.json"
    ).open("r", encoding="utf-8") as report:
        results = json.load(report)
    alerts = results["site"][0]["alerts"]
    alerts[0]["instances"].extend(alerts[1]["instances"])
    alerts[0]["otherinfo"] = ""
    results["site"][0]["alerts"] = [alerts[0]]

    findings = list(result_parser.parse_results(results))

    assert len(findings) == 1
    assert findings[0].entry.title == "Timestamp Disclosure - Unix"
    assert "app.fourthfrontier.com/account" in findings[0].technical_detail
    assert "1704114087" in findings[0].technical_detail
    assert "assets/index-DIkByiun.js" not in findings[0].technical_detail
    assert "1508970993" not in findings[0].technical_detail


def testIsIncapsulaWafResource_whenIncapsulaResourcePath_shouldReturnTrue() -> None:
    """Test detection of the Imperva/Incapsula WAF challenge resource path."""
    assert (
        result_parser.is_incapsula_waf_resource(
            "https://my-amex.be/_Incapsula_Resource?SWJIYLWA=719d34d31c8e3a6e6fffd425f7e032f3&ns=4&cb=108749602"
        )
        is True
    )
    assert (
        result_parser.is_incapsula_waf_resource("http://my-amex.be/_Incapsula_Resource")
        is True
    )


def testIsIncapsulaWafResource_whenOtherPath_shouldReturnFalse() -> None:
    """Test that application pages and nested or differently-cased paths are not suppressed."""
    assert result_parser.is_incapsula_waf_resource("https://my-amex.be/") is False
    assert (
        result_parser.is_incapsula_waf_resource("https://my-amex.be/account") is False
    )
    assert (
        result_parser.is_incapsula_waf_resource(
            "https://my-amex.be/static/_Incapsula_Resource"
        )
        is False
    )
    assert (
        result_parser.is_incapsula_waf_resource(
            "https://my-amex.be/_incapsula_resource"
        )
        is False
    )
    assert result_parser.is_incapsula_waf_resource(None) is False
    assert result_parser.is_incapsula_waf_resource("") is False


def testParseResults_whenHttpsContentAvailableOverHttpForIncapsula_shouldSuppressWafResource() -> (
    None
):
    """Test that an Incapsula WAF resource alert is suppressed while a genuine application page is reported."""
    with (
        pathlib.Path(__file__).parent
        / "zap-https-content-available-http-incapsula-output.json"
    ).open("r", encoding="utf-8") as o:
        results = json.load(o)
        vulnz = list(result_parser.parse_results(results))
        assert len(vulnz) == 1
        assert vulnz[0].entry.title == "HTTPS Content Available via HTTP"
        assert "https://my-amex.be/account" in vulnz[0].technical_detail
        assert "_Incapsula_Resource" not in vulnz[0].technical_detail


def testParseResults_whenPermissionsPolicyMissingOnJsBundle_shouldSuppressBundleInstance() -> (
    None
):
    """Test that a Permissions Policy alert on a JS bundle is suppressed while the HTML page is reported."""
    with (
        pathlib.Path(__file__).parent
        / "zap-permissions-policy-header-not-set-js-bundle-output.json"
    ).open("r", encoding="utf-8") as o:
        results = json.load(o)
        vulnz = list(result_parser.parse_results(results))
        assert len(vulnz) == 1
        assert vulnz[0].entry.title == "Permissions Policy Header Not Set"
        assert (
            vulnz[0].technical_detail
            == "Permissions Policy Header Not Set at https://pigment.app/"
        )


def testParseBigRedirectSizePairs_whenSingleAndMergedExtraInfo_shouldReturnPairsInOrder() -> (
    None
):
    """Test parsing the reported size pairs from single and merged Big Redirect extra info."""
    single_otherinfo = (
        "Location header URI length: 25 [https://my-amex.be/fr-be/].\n\n"
        "Predicted response size: 325.\n\n"
        "Response Body Length: 346."
    )
    merged_otherinfo = (
        f"{single_otherinfo}\n"
        "Location header URI length: 25 [https://my-amex.be/fr-be/].\n\n"
        "Predicted response size: 325.\n\n"
        "Response Body Length: 1200."
    )
    assert result_parser.parse_big_redirect_size_pairs(single_otherinfo) == [(325, 346)]
    assert result_parser.parse_big_redirect_size_pairs(merged_otherinfo) == [
        (325, 346),
        (325, 1200),
    ]


def testParseBigRedirectSizePairs_whenMalformedExtraInfo_shouldReturnEmpty() -> None:
    """Test that missing, mismatched or inline-spoofed measurements yield no size pairs."""
    assert result_parser.parse_big_redirect_size_pairs(
        "Location header URI length: 50 "
        "[https://my-amex.be/?q=Predicted response size: 1 "
        "Response Body Length: 100].\n"
        "Predicted response size: 800.\n"
        "Response Body Length: 850."
    ) == [(800, 850)]
    assert (
        result_parser.parse_big_redirect_size_pairs(
            "Predicted response size: 325.\n"
            "Response Body Length: 346.\n"
            "Predicted response size: 400."
        )
        == []
    )
    assert (
        result_parser.parse_big_redirect_size_pairs("Predicted response size: 325.")
        == []
    )
    assert (
        result_parser.parse_big_redirect_size_pairs("Response Body Length: 346.") == []
    )
    assert result_parser.parse_big_redirect_size_pairs(None) == []
    assert result_parser.parse_big_redirect_size_pairs("") == []


def testIsSmallRedirectBody_whenBodyAbovePredictionAndAtMost512_shouldReturnTrue() -> (
    None
):
    """Test that a Big Redirect body above its prediction and at most 512 bytes is small."""
    assert result_parser.is_small_redirect_body(325, 346) is True
    assert result_parser.is_small_redirect_body(325, 512) is True


def testIsSmallRedirectBody_whenBodyTooLargeOrNotAbovePrediction_shouldReturnFalse() -> (
    None
):
    """Test that larger bodies and bodies not above the prediction are not small."""
    assert result_parser.is_small_redirect_body(325, 513) is False
    assert result_parser.is_small_redirect_body(325, 1200) is False
    assert result_parser.is_small_redirect_body(800, 850) is False
    assert result_parser.is_small_redirect_body(325, 325) is False
    assert result_parser.is_small_redirect_body(800, 346) is False


def testParseResults_whenBigRedirectMergedAlertHasMixedSizes_shouldSuppressSmallInstanceOnly() -> (
    None
):
    """Test that a merged Big Redirect alert suppresses its small instance and reports its large one."""
    with (
        pathlib.Path(__file__).parent / "zap-big-redirect-small-body-output.json"
    ).open("r", encoding="utf-8") as o:
        results = json.load(o)
        vulnz = list(result_parser.parse_results(results))
        assert len(vulnz) == 1
        assert (
            vulnz[0].entry.title
            == "Big Redirect Detected (Potential Sensitive Information Leak)"
        )
        assert (
            vulnz[0].vulnerability_location.metadata[0].value
            == "https://my-amex.be/deep-link"
        )
        assert "GET https://my-amex.be/deep-link" in vulnz[0].technical_detail


def testParseResults_whenBigRedirectSizePairsDoNotMatchInstances_shouldReportAll() -> (
    None
):
    """Test that an older report carrying one size pair for several instances keeps every instance."""
    with (
        pathlib.Path(__file__).parent / "zap-big-redirect-small-body-output.json"
    ).open("r", encoding="utf-8") as o:
        results = json.load(o)
    results["site"][0]["alerts"][0]["otherinfo"] = (
        "Location header URI length: 25 [https://my-amex.be/fr-be/].\n\n"
        "Predicted response size: 325.\n\n"
        "Response Body Length: 346."
    )

    vulnz = list(result_parser.parse_results(results))

    assert len(vulnz) == 2
    uris = [vulnz_item.vulnerability_location.metadata[0].value for vulnz_item in vulnz]
    assert uris == ["https://my-amex.be", "https://my-amex.be/deep-link"]


def testIsCloudflareChallengePlatformUri_whenChallengePath_shouldReturnTrue() -> None:
    """Test detection of Cloudflare's bot-challenge platform path in the alert URI."""
    assert (
        result_parser.is_cloudflare_challenge_platform_uri(
            "https://app.powerdmarc.com/cdn-cgi/challenge-platform/h/g/orchestrate/chl_page/v1?ray=a6f0a1c98f48bc32"
        )
        is True
    )
    assert (
        result_parser.is_cloudflare_challenge_platform_uri(
            "https://app.powerdmarc.com/cdn-cgi/challenge-platform/scripts/jsd/main.js"
        )
        is True
    )


def testIsCloudflareChallengePlatformUri_whenOtherPath_shouldReturnFalse() -> None:
    """Test that application pages and nested or differently-cased paths are not suppressed."""
    assert (
        result_parser.is_cloudflare_challenge_platform_uri(
            "https://app.powerdmarc.com/"
        )
        is False
    )
    assert (
        result_parser.is_cloudflare_challenge_platform_uri(
            "https://app.powerdmarc.com/account"
        )
        is False
    )
    assert (
        result_parser.is_cloudflare_challenge_platform_uri(
            "https://app.powerdmarc.com/static/cdn-cgi/challenge-platform/h/g/orchestrate/chl_page/v1"
        )
        is False
    )
    assert (
        result_parser.is_cloudflare_challenge_platform_uri(
            "https://app.powerdmarc.com/CDN-CGI/challenge-platform/h/g/orchestrate/chl_page/v1"
        )
        is False
    )
    assert (
        result_parser.is_cloudflare_challenge_platform_uri(
            "https://10fastfingers.com/cdn-cgi/rum"
        )
        is False
    )
    assert result_parser.is_cloudflare_challenge_platform_uri(None) is False
    assert result_parser.is_cloudflare_challenge_platform_uri("") is False


def testParseResults_whenStrictTransportSecurityMissingOnCloudflareChallenge_shouldSuppressChallenge() -> (
    None
):
    """Test that an HSTS alert on a Cloudflare challenge page is suppressed while the application page is reported."""
    with (
        pathlib.Path(__file__).parent
        / "zap-strict-transport-security-cloudflare-challenge-output.json"
    ).open("r", encoding="utf-8") as o:
        results = json.load(o)
        vulnz = list(result_parser.parse_results(results))
        assert len(vulnz) == 1
        assert vulnz[0].entry.title == "Strict-Transport-Security Header Not Set"
        assert (
            vulnz[0].technical_detail
            == "Strict-Transport-Security Header Not Set at https://app.powerdmarc.com/account"
        )
        assert "cdn-cgi/challenge-platform" not in vulnz[0].technical_detail
