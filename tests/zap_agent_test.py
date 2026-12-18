"""Unittests for Zap agent."""

import io
import json
import pathlib
import subprocess
from unittest import mock

import pytest
from ostorlab.agent.message import message
from pytest_mock import plugin

from agent import zap_agent

VPN_CONFIG = """[Interface]
# NetShield = 1
# Moderate NAT = off
PrivateKey = PRIVATEKEY=
Address = 0.0.0.0/32
DNS = 1.1.1.1

[Peer]
# AE#12
PublicKey = PUBLICKEY=
AllowedIPs = 0.0.0.0/0
Endpoint = 2.2.2.2:22
"""

EXEC_COMMAND_OUTPUT = subprocess.CompletedProcess(
    args="",
    returncode=0,
    stderr=io.BytesIO(b"..."),
    stdout=io.BytesIO(b"App starting..."),
)


def testAgentZap_whenDomainNameAsset_RunScan(
    scan_message, test_agent, mocker, agent_mock
):
    """Tests running the agent and emitting vulnerabilities."""
    with (pathlib.Path(__file__).parent / "zap-test-output.json").open(
        "r", encoding="utf-8"
    ) as o:
        mock_scan = mocker.patch(
            "agent.zap_wrapper.ZapWrapper.scan", return_value=json.load(o)
        )
        mocker.patch("subprocess.run", return_value=EXEC_COMMAND_OUTPUT)
        mocker.patch("builtins.open", new_callable=mock.mock_open())
        test_agent.start()
        test_agent.process(scan_message)
        assert mock_scan.is_called_once_with("https://test.ostorlab.co")
        assert len(agent_mock) > 0
        assert "v3.report.vulnerability" in [a.selector for a in agent_mock]
        assert agent_mock[0].data.get("vulnerability_location") == {
            "domain_name": {"name": "www.google.com"},
            "metadata": [
                {
                    "type": "URL",
                    "value": "https://www.google.com/url?q=https://policies.google.com/privacy%3Fhl%3Dfr-MA%26fg%3D1&sa=U&usg=AOvVaw0g_jc-KYZ4RUoufhMKiYyz&ved=0ahUKEwivxPDLmuv2AhXE4IUKHZERCIQQ8awCCA0",
                }
            ],
        }
        assert ["domain_name", "metadata"] in [
            list(a.data.get("vulnerability_location", {}).keys()) for a in agent_mock
        ]
        assert (
            agent_mock[0].data.get("dna")
            == '{"location": {"domain_name": {"name": "www.google.com"}, "metadata": [{"type": "URL", "value": "https://www.google.com/url?q=https://policies.google.com/privacy%3Fhl%3Dfr-MA%26fg%3D1&sa=U&usg=AOvVaw0g_jc-KYZ4RUoufhMKiYyz&ved=0ahUKEwivxPDLmuv2AhXE4IUKHZERCIQQ8awCCA0"}]}, "param": "q", "title": "Open Redirect"}'
        )
        assert (
            all(
                agent_mock[i].data.get("dna") is not None
                for i in range(len(agent_mock))
            )
            is True
        )


def testAgentZap_whenDomainNameAssetAndUrlScope_RunScan(
    scan_message_2, test_agent_with_url_scope, mocker, agent_mock
):
    """Tests running the agent and emitting vulnerabilities."""
    with (pathlib.Path(__file__).parent / "zap-test-output.json").open(
        "r", encoding="utf-8"
    ) as o:
        mock_scan = mocker.patch(
            "agent.zap_wrapper.ZapWrapper.scan", return_value=json.load(o)
        )
        mocker.patch("subprocess.run", return_value=EXEC_COMMAND_OUTPUT)
        mocker.patch("builtins.open", new_callable=mock.mock_open())
        test_agent_with_url_scope.start()
        test_agent_with_url_scope.process(scan_message_2)
        assert mock_scan.is_called_once_with("https://ostorlab.co")
        assert len(agent_mock) > 0
        assert "v3.report.vulnerability" in [a.selector for a in agent_mock]
        assert ["domain_name", "metadata"] in [
            list(a.data.get("vulnerability_location", {}).keys()) for a in agent_mock
        ]
        assert agent_mock[1].data.get("vulnerability_location") == {
            "domain_name": {"name": "www.google.com"},
            "metadata": [
                {
                    "type": "URL",
                    "value": "https://www.google.com/url?q=https://policies.google.com/terms%3Fhl%3Dfr-MA%26fg%3D1&sa=U&usg=AOvVaw3LU-vlWBv4WomQqSiinRwS&ved=0ahUKEwivxPDLmuv2AhXE4IUKHZERCIQQ8qwCCA4",
                }
            ],
        }
        assert (
            all(
                agent_mock[i].data.get("dna") is not None
                for i in range(len(agent_mock))
            )
            is True
        )
        assert (
            agent_mock[1].data.get("dna")
            == '{"location": {"domain_name": {"name": "www.google.com"}, "metadata": [{"type": "URL", "value": "https://www.google.com/url?q=https://policies.google.com/terms%3Fhl%3Dfr-MA%26fg%3D1&sa=U&usg=AOvVaw3LU-vlWBv4WomQqSiinRwS&ved=0ahUKEwivxPDLmuv2AhXE4IUKHZERCIQQ8qwCCA4"}]}, "param": "q", "title": "Open Redirect"}'
        )


def testAgentZap_whenDomainNameAssetAndUrlScope_NotRunScan(
    scan_message, test_agent_with_url_scope, mocker, agent_mock
):
    """Tests running the agent and emitting vulnerabilities."""
    with (pathlib.Path(__file__).parent / "zap-test-output.json").open(
        "r", encoding="utf-8"
    ) as o:
        mock_scan = mocker.patch(
            "agent.zap_wrapper.ZapWrapper.scan", return_value=json.load(o)
        )
        mocker.patch("subprocess.run", return_value=EXEC_COMMAND_OUTPUT)
        mocker.patch("builtins.open", new_callable=mock.mock_open())
        test_agent_with_url_scope.start()
        test_agent_with_url_scope.process(scan_message)
        mock_scan.assert_not_called()


def testAgentZap_whenLinkAsset_RunScan(
    scan_message_link, test_agent, mocker, agent_mock
):
    """Tests running the agent and emitting vulnerabilities."""
    with (pathlib.Path(__file__).parent / "zap-test-output.json").open(
        "r", encoding="utf-8"
    ) as o:
        mock_scan = mocker.patch(
            "agent.zap_wrapper.ZapWrapper.scan", return_value=json.load(o)
        )
        mocker.patch("subprocess.run", return_value=EXEC_COMMAND_OUTPUT)
        mocker.patch("builtins.open", new_callable=mock.mock_open())
        test_agent.start()
        test_agent.process(scan_message_link)
        assert mock_scan.is_called_once_with("https://test.ostorlab.co")
        assert len(agent_mock) > 0
        assert agent_mock[0].selector == "v3.report.vulnerability"


def testAgentZap_whenScanResultsFileIsEmpty_doesNotCrash(
    scan_message, test_agent, mocker, agent_mock
):
    """Tests running the agent when the scan results file is empty and does not cause a crash."""

    mocker.patch(
        "subprocess.run",
        return_value=subprocess.CalledProcessError(cmd="", returncode=0),
    )
    mocker.patch("subprocess.run", return_value=EXEC_COMMAND_OUTPUT)
    mocker.patch("builtins.open", new_callable=mock.mock_open())
    mocker.patch("agent.zap_wrapper.OUTPUT_DIR", ".")
    test_agent.start()
    test_agent.process(scan_message)

    assert len(agent_mock) == 0


def testAgentZap_whenVpnCountry_RunScan(
    scan_message_link, test_agent_with_vpn, mocker, agent_mock
):
    """Tests running the agent with vpn_country and emitting vulnerabilities."""
    with (pathlib.Path(__file__).parent / "zap-test-output.json").open(
        "r", encoding="utf-8"
    ) as o:
        mock_scan = mocker.patch(
            "agent.zap_wrapper.ZapWrapper.scan", return_value=json.load(o)
        )

        use_vpn_mock = mocker.patch(
            "agent.zap_agent.ZapAgent.use_vpn", return_value=None
        )
        mocker.patch("subprocess.run", return_value=EXEC_COMMAND_OUTPUT)
        test_agent_with_vpn.start()
        test_agent_with_vpn.process(scan_message_link)
        assert mock_scan.is_called_once_with("https://test.ostorlab.co")
        assert use_vpn_mock.call_args_list[0].args[0] == VPN_CONFIG
        assert len(agent_mock) > 0
        assert agent_mock[0].selector == "v3.report.vulnerability"


def testUseVpn_whenConfigFile_callVPN(
    scan_message_link, test_agent_with_vpn, mocker, agent_mock
):
    """Tests set up VPN when call androguard."""
    with (pathlib.Path(__file__).parent / "zap-test-output.json").open(
        "r", encoding="utf-8"
    ) as o:
        mocker.patch("agent.zap_wrapper.ZapWrapper.scan", return_value=json.load(o))

        mocker.patch("subprocess.run", return_value=EXEC_COMMAND_OUTPUT)
        mocker.patch(
            "agent.zap_agent.ZapAgent._save_vpn_and_dns_configurations",
            return_value=None,
        )
        subprocess_mocker = mocker.patch(
            "subprocess.run", return_value=EXEC_COMMAND_OUTPUT
        )

        test_agent_with_vpn.start()
        test_agent_with_vpn.process(scan_message_link)

        assert subprocess_mocker.call_count == 1
        assert subprocess_mocker.call_args_list[0].args[0] == ["wg-quick", "up", "wg0"]


def testAgentZap_whenProxyIsProvided_RunScanWithProxyArguments(
    scan_message_2: message.Message,
    test_agent_with_proxy: zap_agent.ZapAgent,
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message,],
) -> None:
    """Tests running the agent and emitting vulnerabilities."""
    del agent_mock
    mocker.patch("agent.zap_wrapper.OUTPUT_DIR", ".")
    mock_subprocess = mocker.patch("subprocess.run", return_value=None)
    mocker.patch("builtins.open", new_callable=mock.mock_open())

    test_agent_with_proxy.start()
    test_agent_with_proxy.process(scan_message_2)

    assert mock_subprocess.call_count == 1
    assert mock_subprocess.call_args[0][0] == [
        "/zap/zap-full-scan.py",
        "-d",
        "-t",
        "https://ostorlab.co",
        "-m",
        "10",
        "-z",
        "-config network.connection.httpProxy.enabled=true -config network.connection.httpProxy.host=proxy.ostorlab.co -config network.connection.httpProxy.port=8899",
        "-j",
        "-J",
        mock.ANY,
    ]


def testAgentZap_whenResultsContainFindingsOutOfScope_onlyInScopeTargetsShouldBeReports(
    scan_message_2: message.Message,
    test_agent_with_url_scope: zap_agent.ZapAgent,
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message,],
) -> None:
    """Ensure that the url-regex when provided is also applied on the targets of zap."""
    with (pathlib.Path(__file__).parent / "zap-output-with-multiple-targets.json").open(
        "r", encoding="utf-8"
    ) as o:
        mock_scan = mocker.patch(
            "agent.zap_wrapper.ZapWrapper.scan", return_value=json.load(o)
        )
        mocker.patch("subprocess.run", return_value=EXEC_COMMAND_OUTPUT)
        mocker.patch("builtins.open", new_callable=mock.mock_open())

        test_agent_with_url_scope.start()
        test_agent_with_url_scope.process(scan_message_2)

        assert mock_scan.is_called_once_with("https://test.ostorlab.co")
        assert len(agent_mock) == 1
        assert agent_mock[0].selector == "v3.report.vulnerability"


def testAgentZapProcess_whenSameTargetReceivedTwice_scansTargetOnce(
    scan_message_link: message.Message,
    test_agent: zap_agent.ZapAgent,
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    """The same target sent in several messages is scanned only once."""
    mock_scan = mocker.patch(
        "agent.zap_wrapper.ZapWrapper.scan", return_value={"site": []}
    )
    same_link_with_slash = message.Message.from_data(
        "v3.asset.link", data={"url": "https://TEST.ostorlab.co/", "method": "GET"}
    )
    test_agent.start()

    test_agent.process(scan_message_link)
    test_agent.process(scan_message_link)
    test_agent.process(same_link_with_slash)

    assert mock_scan.call_count == 1
    mock_scan.assert_called_once_with("https://test.ostorlab.co")


def testAgentZapProcess_whenDifferentTargetsReceived_scansEachTarget(
    scan_message_link: message.Message,
    test_agent: zap_agent.ZapAgent,
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    """Different targets are each scanned."""
    mock_scan = mocker.patch(
        "agent.zap_wrapper.ZapWrapper.scan", return_value={"site": []}
    )
    other_link = message.Message.from_data(
        "v3.asset.link", data={"url": "https://ostorlab.co/login", "method": "GET"}
    )
    test_agent.start()

    test_agent.process(scan_message_link)
    test_agent.process(other_link)

    assert mock_scan.call_count == 2


def testAgentZapProcess_whenLinksDifferOnlyInQuery_scansEachLink(
    test_agent: zap_agent.ZapAgent,
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    """Links that share a path but have a different query string are each scanned."""
    mock_scan = mocker.patch(
        "agent.zap_wrapper.ZapWrapper.scan", return_value={"site": []}
    )
    first_link = message.Message.from_data(
        "v3.asset.link",
        data={"url": "https://test.ostorlab.co/search?q=a", "method": "GET"},
    )
    second_link = message.Message.from_data(
        "v3.asset.link",
        data={"url": "https://test.ostorlab.co/search?q=b", "method": "GET"},
    )
    test_agent.start()

    test_agent.process(first_link)
    test_agent.process(second_link)

    assert mock_scan.call_count == 2


def testAgentZapProcess_whenScanFailsThenTargetReceivedAgain_scansTargetAgain(
    scan_message_link: message.Message,
    test_agent: zap_agent.ZapAgent,
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    """A target whose scan failed is not marked as scanned and is scanned again."""
    mock_scan = mocker.patch(
        "agent.zap_wrapper.ZapWrapper.scan", side_effect=[RuntimeError("boom"), {}]
    )
    test_agent.start()
    with pytest.raises(RuntimeError):
        test_agent.process(scan_message_link)

    test_agent.process(scan_message_link)

    assert mock_scan.call_count == 2


def testAgentZapProcess_whenScanProducesNoReportThenTargetReceivedAgain_scansTargetAgain(
    scan_message_link: message.Message,
    test_agent: zap_agent.ZapAgent,
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    """A target whose scan left no valid report is not marked as scanned."""
    mock_scan = mocker.patch(
        "agent.zap_wrapper.ZapWrapper.scan", side_effect=[{}, {"site": []}]
    )
    test_agent.start()
    test_agent.process(scan_message_link)

    test_agent.process(scan_message_link)

    assert mock_scan.call_count == 2


def testAgentZapProcess_whenLinksDifferOnlyInDefaultPortOrFragment_scansTargetOnce(
    scan_message_link: message.Message,
    test_agent: zap_agent.ZapAgent,
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    """A default port or a fragment does not make a new target."""
    mock_scan = mocker.patch(
        "agent.zap_wrapper.ZapWrapper.scan", return_value={"site": []}
    )
    with_default_port = message.Message.from_data(
        "v3.asset.link", data={"url": "https://test.ostorlab.co:443/", "method": "GET"}
    )
    with_fragment = message.Message.from_data(
        "v3.asset.link",
        data={"url": "https://test.ostorlab.co#section", "method": "GET"},
    )
    test_agent.start()

    test_agent.process(scan_message_link)
    test_agent.process(with_default_port)
    test_agent.process(with_fragment)

    mock_scan.assert_called_once_with("https://test.ostorlab.co")


def testAgentZapProcess_whenLinkUsesNonDefaultPort_scansItSeparately(
    scan_message_link: message.Message,
    test_agent: zap_agent.ZapAgent,
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    """A non-default port is a different target."""
    mock_scan = mocker.patch(
        "agent.zap_wrapper.ZapWrapper.scan", return_value={"site": []}
    )
    with_other_port = message.Message.from_data(
        "v3.asset.link", data={"url": "https://test.ostorlab.co:8443/", "method": "GET"}
    )
    test_agent.start()

    test_agent.process(scan_message_link)
    test_agent.process(with_other_port)

    assert mock_scan.call_count == 2


def testAgentZapProcess_whenLinksDifferOnlyInUserinfoCase_scansEachLink(
    test_agent: zap_agent.ZapAgent,
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    """The userinfo is case-sensitive, so it is kept as is in the dedup key."""
    mock_scan = mocker.patch(
        "agent.zap_wrapper.ZapWrapper.scan", return_value={"site": []}
    )
    first_link = message.Message.from_data(
        "v3.asset.link",
        data={"url": "https://Admin:Pass@test.ostorlab.co", "method": "GET"},
    )
    second_link = message.Message.from_data(
        "v3.asset.link",
        data={"url": "https://admin:Pass@TEST.ostorlab.co", "method": "GET"},
    )
    test_agent.start()

    test_agent.process(first_link)
    test_agent.process(second_link)

    assert mock_scan.call_count == 2


def testAgentZapProcess_whenDefaultPortHasLeadingZeros_scansTargetOnce(
    scan_message_link: message.Message,
    test_agent: zap_agent.ZapAgent,
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    """A default port written with leading zeros is still dropped from the key."""
    mock_scan = mocker.patch(
        "agent.zap_wrapper.ZapWrapper.scan", return_value={"site": []}
    )
    with_padded_port = message.Message.from_data(
        "v3.asset.link", data={"url": "https://test.ostorlab.co:0443/", "method": "GET"}
    )
    test_agent.start()

    test_agent.process(scan_message_link)
    test_agent.process(with_padded_port)

    mock_scan.assert_called_once_with("https://test.ostorlab.co")


def testAgentZapProcess_whenIpv6LinksDifferOnlyInDefaultPort_scansTargetOnce(
    test_agent: zap_agent.ZapAgent,
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    """An IPv6 host keeps its brackets in the key once the default port is dropped."""
    mock_scan = mocker.patch(
        "agent.zap_wrapper.ZapWrapper.scan", return_value={"site": []}
    )
    without_port = message.Message.from_data(
        "v3.asset.link", data={"url": "https://[::1]", "method": "GET"}
    )
    with_default_port = message.Message.from_data(
        "v3.asset.link", data={"url": "https://[::1]:443/", "method": "GET"}
    )
    test_agent.start()

    test_agent.process(without_port)
    test_agent.process(with_default_port)

    mock_scan.assert_called_once_with("https://[::1]")


def testAgentZapProcess_whenLinkIsMalformed_scansTargetAsIs(
    test_agent: zap_agent.ZapAgent,
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    """A URL that urlparse rejects is still scanned, keyed on the raw target."""
    mock_scan = mocker.patch("agent.zap_wrapper.ZapWrapper.scan", return_value={})
    malformed_link = message.Message.from_data(
        "v3.asset.link", data={"url": "https://[::1/", "method": "GET"}
    )
    test_agent.start()

    test_agent.process(malformed_link)

    mock_scan.assert_called_once_with("https://[::1/")


def testAgentZapProcess_whenInvalidPortLinksDifferOnlyInHostCase_scansTargetOnce(
    test_agent: zap_agent.ZapAgent,
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    """An invalid port still gets a lowercased host in the dedup key."""
    mock_scan = mocker.patch(
        "agent.zap_wrapper.ZapWrapper.scan", return_value={"site": []}
    )
    upper_host = message.Message.from_data(
        "v3.asset.link", data={"url": "https://TEST.ostorlab.co:99999", "method": "GET"}
    )
    lower_host = message.Message.from_data(
        "v3.asset.link", data={"url": "https://test.ostorlab.co:99999", "method": "GET"}
    )
    test_agent.start()

    test_agent.process(upper_host)
    test_agent.process(lower_host)

    mock_scan.assert_called_once_with("https://TEST.ostorlab.co:99999")
