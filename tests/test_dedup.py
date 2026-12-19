from datetime import UTC, datetime, timedelta

from cyberwatch.core.dedup import Candidate, ClusterOptions, cluster

NOW = datetime(2026, 12, 19, tzinfo=UTC)


def item(id, title="", *cves, hours=0.0, site=None, language="en", free_title=True):
    return Candidate(
        id=id,
        title=title or id,
        language=language,
        site=site or f"{id}.example",
        date=NOW + timedelta(hours=hours),
        cves=frozenset(cves),
        free_title=free_title,
    )


def groups(*items, **options):
    """The clusters with more than one item, as sets of ids."""
    found: dict[str, set[str]] = {}
    for item_id, cluster_id in cluster(items, ClusterOptions(**options)).items():
        assert cluster_id in {i.id for i in items}
        found.setdefault(cluster_id, set()).add(item_id)
    return sorted((g for g in found.values() if len(g) > 1), key=sorted)


def test_same_cve():
    items = [item("a", "", "CVE-1"), item("b", "", "CVE-1"), item("c", "", "CVE-2"), item("d")]
    assert groups(*items) == [{"a", "b"}]


def test_single_cves_join_the_story_that_covers_them():
    items = [item("x", "", "CVE-1"), item("y", "", "CVE-2"), item("both", "", "CVE-1", "CVE-2")]
    assert groups(*items) == [{"both", "x", "y"}]


def test_groups_do_not_chain():
    # b overlaps with a and with c, but a and c have nothing in common.
    a = item("a", "", "CVE-1", "CVE-2", "CVE-3")
    b = item("b", "", "CVE-3", "CVE-4", "CVE-5")
    c = item("c", "", "CVE-5", "CVE-6", "CVE-7")
    assert groups(a, b, c) == []


def test_roundups_do_not_attract_everything():
    many = [f"CVE-{n}" for n in range(6)]
    assert groups(item("roundup", "", *many), item("a", "", "CVE-1")) == []


def test_same_cve_long_ago_is_another_story():
    old, new = item("old", "", "CVE-1", hours=-24 * 60), item("new", "", "CVE-1")
    assert groups(old, new) == []
    assert groups(old, new, cve_window_days=90) == [{"new", "old"}]


HEADLINES = (
    "1Password links November security breach to fake job interview",
    "Fake Job Interview Led to 1Password Data Breach",
)


def test_similar_titles():
    a, b = item("a", HEADLINES[0]), item("b", HEADLINES[1], hours=10)
    assert groups(a, b) == [{"a", "b"}]


def test_similar_titles_need_different_sites_and_close_dates():
    a = item("a", HEADLINES[0], site="same.example")
    assert groups(a, item("b", HEADLINES[1], site="same.example")) == []
    assert groups(a, item("b", HEADLINES[1], hours=100)) == []


def test_templated_titles_are_not_compared():
    title = "Multiple Vulnerabilities in {} Could Allow for Arbitrary Code Execution"
    a = item("a", title.format("PHP"), free_title=False)
    b = item("b", title.format("PHP products"), free_title=False)
    assert groups(a, b) == []


def test_similar_titles_about_different_cves_stay_apart():
    a = item("a", "Fortinet FortiWeb appliance firewall bug fixed again", "CVE-1")
    b = item("b", "Fortinet FortiWeb appliance firewall bug fixed again", "CVE-2")
    assert groups(a, b) == []


def test_unrelated_titles():
    a = item("a", "Polish energy giants hit by cyberattacks disrupting sales")
    b = item("b", "German energy supplier publishes yearly sustainability report")
    assert groups(a, b) == []


def test_title_links_join_cve_groups():
    a = item("a", "SonicWall gateway appliance zero-day hits hospitals", "CVE-1")
    b = item("b", "Unrelated words entirely", "CVE-1")
    c = item("c", "SonicWall gateway appliance zero-day hits many hospitals")
    assert groups(a, b, c) == [{"a", "b", "c"}]


def test_cluster_id_is_the_oldest_item():
    items = [item("z", "", "CVE-1", hours=-5), item("a", "", "CVE-1"), item("m", "", "CVE-1")]
    assert set(cluster(items, ClusterOptions()).values()) == {"z"}
    assert cluster(reversed(items), ClusterOptions()) == cluster(items, ClusterOptions())
    assert cluster([], ClusterOptions()) == {}
