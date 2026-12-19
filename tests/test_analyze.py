"""Classification and extraction. Headlines are real ones, from December 2026."""

import pytest

from cyberwatch.core.analyze import Analyzer, extract_cves
from cyberwatch.core.models import ItemType
from cyberwatch.core.rules import bundled_rules


@pytest.fixture(scope="module")
def analyzer():
    return Analyzer(bundled_rules())


@pytest.fixture
def analyze(analyzer, bundled):
    def run(title, summary="", source=None, **kwargs):
        config = bundled[source] if source else None
        return analyzer.analyze(title=title, summary=summary, source=config, **kwargs)

    return run


def test_extract_cves():
    text = "cve-2026-1234, CVE‑2026‑99999 (CVE-2026-1234) 漏洞CVE-2025-0001复现 CVE-2026-123 CVE-3026-12345"
    # The last two are malformed. The one glued to Chinese text has no \b before it.
    assert extract_cves(text) == ["CVE-2026-1234", "CVE-2026-99999", "CVE-2025-0001"]


@pytest.mark.parametrize(
    ("title", "expected"),
    [
        ("Polish energy giants hit by cyberattacks disrupting gas station sales", ItemType.INCIDENT),
        ("Cyberangriff trifft Polens Energiekonzern Orlen in mehreren Ländern", ItemType.INCIDENT),
        ("Quest Diagnostics breach exposes health data of 2.45 million patients", ItemType.DATA_BREACH),
        ("Jacquie et Michel : deux fuites affichées !", ItemType.DATA_BREACH),
        ("Booking sofre vazamento que expõe dados de viajantes", ItemType.DATA_BREACH),
        ("170 万本护照躺在泄露数据里", ItemType.DATA_BREACH),
        ("Booba Project: A New Extortion Group Targeting Healthcare", ItemType.RANSOMWARE),
        ("Finland sounds alarm over Russian spies targeting Signal users", ItemType.APT),
        ("A new Rekoobe variant seen in the wild: backdoor analysis", ItemType.MALWARE),
        ("Quishing per Einschreiben: Betrüger verschicken gefälschte Bank-Schreiben", ItemType.PHISHING),
        ("Golpistas enviam mensagens no WhatsApp: novo golpe", ItemType.PHISHING),
        ("PHP corrige cinq failles critiques dans ses versions 8.2 à 8.6", ItemType.VULNERABILITY),
        ("Cisco ASA 与 FTD 防火墙 VPN Web 服务器远程代码执行漏洞", ItemType.VULNERABILITY),
        ("Max-Severity Cisco, Barracuda Edge Device Flaws Under Attack", ItemType.EXPLOITED),
        ("Cibercriminosos exploram falha crítica no FortiWeb", ItemType.EXPLOITED),
        ("F5 BIG-IP APM - Zero-Day Schwachstelle wird aktiv ausgenutzt", ItemType.EXPLOITED),
        ("Zero-Day Schwachstelle seit mindestens August ausgenutzt", ItemType.EXPLOITED),
        ("Pare-feu Cisco : une vulnérabilité critique activement exploitée", ItemType.EXPLOITED),
        ("Drupal Warns of Actively Exploited Flaw That Can Expose Restricted Data", ItemType.EXPLOITED),
        ("Canada launches cybersecurity action plan amid AI threats", ItemType.POLICY),
        ("The Citizen Lab at 25: Impact Report", ItemType.NEWS),
    ],
)  # fmt: skip
def test_classification(analyze, title, expected):
    assert analyze(title).item_type is expected


def test_attacks_without_a_flaw_are_not_exploitation(analyze):
    result = analyze("Hospital network under attack", "Systems were taken offline.")
    assert result.item_type is ItemType.INCIDENT
    assert not result.says_exploited


@pytest.mark.parametrize(
    "summary",
    [
        "A flaw in Foo. There is no evidence of exploitation in the wild.",
        "A flaw in Foo. We are not aware of any malicious exploitation of this issue.",
        "This vulnerability has not been actively exploited.",
        "Die Schwachstelle wird nach aktuellem Stand nicht aktiv ausgenutzt.",
        "该漏洞暂未发现在野利用。",
    ],
)
def test_denials_are_not_claims(analyze, summary):
    assert not analyze("Foo vulnerability fixed", summary).says_exploited


def test_a_denial_does_not_hide_a_claim(analyze):
    summary = "The flaw has not been patched. It is being actively exploited."
    assert analyze("Foo vulnerability", summary).says_exploited


def test_source_context(analyze):
    # Advisory feeds have terse titles, but what they say can still be urgent.
    title = "Acronis security advisory (AV26-1281) - Update 1"
    assert analyze(title, source="cccs-alerts").item_type is ItemType.ADVISORY
    urgent = analyze(title, "CVE-2026-152070 is exploited in the wild.", "cccs-alerts")
    assert urgent.item_type is ItemType.EXPLOITED
    # A database of exploits holds exploits, whatever their titles say.
    assert analyze("Foo 1.0 - SQL Injection", source="exploit-db").item_type is ItemType.EXPLOIT
    # CERTs also publish things that are not advisories.
    assert analyze("Cursos: Agenda 2027", source="cert-br").item_type is ItemType.NEWS


def test_primary_and_mentioned_cves(analyze):
    headline = analyze("CVE-2026-1111 in Foo", "Incomplete fix for CVE-2025-2222.")
    assert headline.primary_cves == ("CVE-2026-1111",)
    assert headline.mentioned_cves == ("CVE-2025-2222",)

    summary = analyze("Flaw in Foo", "Tracked as CVE-2026-1111.", body="See CVE-2025-2222.")
    assert summary.primary_cves == ("CVE-2026-1111",)
    assert summary.mentioned_cves == ("CVE-2025-2222",)

    # Some feeds have no summary, only a body.
    body = analyze("Foo security advisory", body="This fixes CVE-2026-1111.")
    assert body.primary_cves == ("CVE-2026-1111",)


@pytest.mark.parametrize(
    ("title", "summary", "tags", "cvss", "level"),
    [
        ("[NEU] [hoch] DrayTek Vigor: Mehrere Schwachstellen", "", ["hoch"], None, "high"),
        ("PAN-OS: Session Fixation (Severity: MEDIUM)", "", [], None, "medium"),
        ("Prototype pollution in Vaadin", "", ["CVE-2026-1", "critical"], None, "critical"),
        ("Out-of-bound write", "CVSSv3 Score: 7.7 An Out-of-bounds Write", [], 7.7, None),
        ("ZDI-CAN-37220: FreeBSD", "A CVSS score 8.2 AV:L/AC:L severity", [], 8.2, None),
        ("Cisco flaw, CVSS 10.0, patched", "", [], 10.0, None),
        ("Foo 9.8 released", "Nothing to see", ["News"], None, None),
    ],
)
def test_stated_severity(analyze, title, summary, tags, cvss, level):
    result = analyze(title, summary, tags=tags)
    assert (result.stated_cvss, result.stated_level) == (cvss, level)


def entities(result, kind):
    return {value for k, value in result.entities if k == kind}


def test_entities(analyze):
    result = analyze(
        "Lazarus hackers breach Polish hospital through FortiGate VPN",
        "The ransomware attack used LockBit. SQL injection in WordPress was the entry point.",
    )
    assert entities(result, "vendor") == {"Fortinet", "WordPress"}
    assert entities(result, "actor") == {"Lazarus"}
    assert entities(result, "malware") == {"Lockbit"}
    assert entities(result, "sector") == {"health"}
    assert entities(result, "target-country") == {"Poland"}
    assert entities(result, "weakness") == {"SQL injection"}


def test_attackers_are_not_targets(analyze):
    result = analyze("Russian hackers attack Ukraine with new malware")
    assert entities(result, "target-country") == {"Ukraine"}
    result = analyze("China-linked APT compromised German ministries")
    assert entities(result, "target-country") == {"Germany"}


def test_common_words_are_not_names(analyze):
    text = "We play a royal role, spring forward, and arm the interlock with meta data. Tell us!"
    assert analyze("Nothing here", text).entities == frozenset()
    assert entities(analyze("Cisco IOS flaw"), "vendor") == {"Cisco"}
    assert entities(analyze("微软Windows漏洞"), "platform") == {"Windows"}


def test_nvd_vendor_names_are_normalized(analyzer):
    assert analyzer.vendor("checkpoint") == "Check Point"
    assert analyzer.vendor("red_hat") == "Red Hat"
    assert analyzer.vendor("some_vendor") == "Some Vendor"
    assert analyzer.vendor("iNet Wireless") == "iNet Wireless"
    assert analyzer.weaknesses(["CWE-89", "CWE-99999"]) == {"SQL injection"}


def test_official_alerts(analyze):
    alert = "https://www.cert.cyber.gouv.fr/alerte/CERTFR-2026-ALE-023/"
    notice = "https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1/"
    assert analyze("Vulnérabilité", source="cert-fr", url=alert).official_alert
    assert not analyze("Vulnérabilité", source="cert-fr", url=notice).official_alert
