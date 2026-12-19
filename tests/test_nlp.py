"""Language tools. The translation engine is simulated: the models are large."""

import asyncio
import hashlib
import io
import zipfile
from types import SimpleNamespace

import httpx
import pytest

from cyberwatch.core.http import HttpError, HttpFetcher
from cyberwatch.core.rules import bundled_rules
from cyberwatch.nlp.identifiers import restore_identifiers
from cyberwatch.nlp.langdetect import detect_language
from cyberwatch.nlp.models import ModelError, ModelInfo, ModelStore
from cyberwatch.nlp.sentences import split_sentences, split_words
from cyberwatch.nlp.summarize import LexRankSummarizer, prose
from cyberwatch.nlp.translate import ArgosTranslator, Glossary


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("One flaw. Two flaws! Three?", ["One flaw.", "Two flaws!", "Three?"]),
        ("Version 7.0.2 is out. Update.", ["Version 7.0.2 is out.", "Update."]),
        ("See the bulletin (cf. Section 2). Then patch.",
         ["See the bulletin (cf. Section 2).", "Then patch."]),
        ("Dr. Smith of the U.S. Army agreed.", ["Dr. Smith of the U.S. Army agreed."]),
        ("漏洞已修复。请立即更新！谢谢", ["漏洞已修复。", "请立即更新！", "谢谢"]),
        ("He said “patch now.” They did.", ["He said “patch now.”", "They did."]),
        ("Title\nText", ["Title", "Text"]),
        ("", []),
    ],
)  # fmt: skip
def test_split_sentences(text, expected):
    assert split_sentences(text) == expected


def test_split_words():
    assert split_words("L'Anssi: zero-day, v7.0") == ["l'anssi", "zero-day", "v7.0"]
    assert split_words("利用Redis漏洞") == ["利用", "redis", "漏洞"]


def test_language_is_detected_where_sources_mix_several():
    title = "RustDuck: An In-Depth Analysis of a Two-Stage Botnet"
    summary = "We discovered a new family of malware that spreads through exposed routers."
    assert detect_language(title, summary, "zh") == "en"
    korean = "LG 조사로 인해 한국의 산업 사이버 방어 체계가 면밀히 검토되고 있다"
    assert detect_language(korean, "", "en") == "ko"


@pytest.mark.parametrize(
    ("title", "summary"),
    [
        # Real titles that the detector takes for German and Italian.
        ("ICSA-26-300-02: Mitsubishi Electric Iconics Digital Solutions", ""),
        ("WebKitGTK and WPE WebKit Security Advisory WSA-2026-0008",
         "WebKitGTK, WPE WebKit, Safari, libwebkit2gtk, Igalia, Carlos Garcia Campos, Adrian Perez"),
    ],
)  # fmt: skip
def test_product_names_do_not_change_the_language(title, summary):
    assert detect_language(title, summary, "en") == "en"


@pytest.mark.parametrize(
    ("source", "translated", "expected"),
    [
        # All of these were seen in real translations.
        ("CVE-2026-120201 Jpom 认证绕过", "CVE-2026-1201 Jpom bypass",
         "CVE-2026-120201 Jpom bypass"),
        ("把用户名改成 anonymous", "Change the name to anonymus", "Change the name to anonymous"),
        ("Apache Tomcat 漏洞", "Apace Tomcat vulnerability", "Apache Tomcat vulnerability"),
        ("[Mise à jour du 9 février 2026]", "[Updated February 9, 20206]",
         "[Updated February 9, 2026]"),
        # Lost altogether.
        ("漏洞 CVE-2026-1111", "A vulnerability", "A vulnerability (CVE-2026-1111)"),
        # Invented.
        ("一个漏洞", "A flaw CVE-2026-9999", "A flaw "),
        # Two that were swapped for others: each gets its closest.
        ("CVE-2026-11111 和 CVE-2026-22222", "CVE-2026-1111 and CVE-2026-2222",
         "CVE-2026-11111 and CVE-2026-22222"),
        # Ordinary words and plurals are left alone.
        ("多个 Agent 框架", "Multiple agents frameworks", "Multiple agents frameworks"),
    ],
)  # fmt: skip
def test_identifiers_survive_translation(source, translated, expected):
    foreign = any("\u4e00" <= c <= "\u9fff" for c in source)
    assert restore_identifiers(source, translated, latin_is_foreign=foreign) == expected


def test_french_words_are_not_taken_for_identifiers():
    text = restore_identifiers("Une attaque importante", "An important attack", latin_is_foreign=False)
    assert text == "An important attack"


def test_glossary():
    glossary = Glossary(bundled_rules().glossary)
    assert glossary.apply("Une faille critique", "fr") == "Une vulnérabilité critique"
    assert glossary.apply("[NEU] [mittel] vim", "de") == "[NEW] [medium] vim"
    # The longest expression wins.
    chinese = glossary.apply("远程代码执行漏洞", "zh")
    assert chinese.strip() == "remote code execution vulnerability"
    with pytest.raises(ValueError, match="glossary: fr"):
        Glossary({"fr": {"[": "x"}})


class FakeEngine:
    """Upper-cases everything, and records what it was given."""

    def __init__(self):
        self.seen = []

    def translate_batch(self, batch, **_):
        self.seen += ["".join(tokens) for tokens in batch]
        return [SimpleNamespace(hypotheses=[[t.upper() for t in tokens]]) for tokens in batch]


@pytest.fixture
def translator(tmp_path, monkeypatch):
    argos = ArgosTranslator(ModelStore(tmp_path), {"zh": {"漏洞": "flaw"}})
    argos.engine = FakeEngine()
    # Like SentencePiece, which marks the start of each word.
    tokenizer = SimpleNamespace(encode=lambda s, out_type: [f"\u2581{w}" for w in s.split()])
    monkeypatch.setattr(argos, "_load", lambda language: (argos.engine, tokenizer))
    return argos


def test_translation_keeps_the_layout(translator):
    texts = ["Un titre", "", "Une phrase. Une autre.\nSuite"]
    assert translator.translate(texts, "fr") == [
        "UN TITRE", "", "UNE PHRASE. UNE AUTRE.\nSUITE"
    ]  # fmt: skip


def test_repeated_sentences_are_translated_once(translator):
    assert translator.translate(["Même texte", "Même texte"], "fr") == ["MÊME TEXTE"] * 2
    assert len(translator.engine.seen) == 1


def test_english_inside_chinese_articles_is_left_alone(translator):
    assert translator.translate(["An English title", "这是漏洞"], "zh")[0] == "An English title"
    assert translator.engine.seen == ["\u2581这是\u2581flaw"]


def test_long_sentences_are_cut(translator):
    translator.translate(["，".join(f"很长的句子{i}" for i in range(60))], "zh")
    assert len(translator.engine.seen) > 1
    assert max(map(len, translator.engine.seen)) <= 125


def test_the_glossary_is_part_of_the_name(tmp_path):
    one = ArgosTranslator(ModelStore(tmp_path), {"fr": {"a": "b"}})
    two = ArgosTranslator(ModelStore(tmp_path), {"fr": {"a": "c"}})
    assert one.name != two.name
    assert one.languages == frozenset()


ARTICLE = """Breaking news
Attackers are exploiting a critical flaw in the Acme gateway, the vendor said on Monday.
The flaw lets attackers run commands on the Acme gateway without any authentication.
Acme published a patch for the gateway and asks administrators to install it immediately.
| Product | Version |
- Gateway 1.0
Subscribe to our newsletter to receive the best stories every single day of the week.
The company has offices in forty countries and was founded in a garage long ago.
Researchers saw attackers use the flaw to install backdoors on more than 500 gateways.
curl -X POST http://x/$(id) && rm -rf /tmp/{a,b,c} | sh; echo "${PATH}" > /dev/null 2>&1.
Administrators who cannot install the patch should disable the gateway's web interface."""


def test_summary_picks_whole_sentences():
    summary = LexRankSummarizer().summarize(ARTICLE, "en")
    sentences = split_sentences(summary)
    assert 3 <= len(sentences) <= 5
    assert all(s in ARTICLE for s in sentences)
    assert summary.startswith("Attackers are exploiting a critical flaw")
    for noise in ("newsletter", "curl", "|", "Breaking news"):
        assert noise not in summary


def test_summary_of_short_and_empty_texts():
    summarizer = LexRankSummarizer()
    text = "A single sentence that says everything there is to say."
    assert summarizer.summarize(text, "en") == text
    assert summarizer.summarize("", "en") == ""
    assert prose("Only a heading") == []


@pytest.mark.parametrize("language", ["en", "fr", "de", "pt", "zh", "ru"])
def test_every_language_can_be_summarized(language):
    sentence = "攻击者正在利用该网关中的第{}个严重漏洞。" if language == "zh" else (
        "Attackers exploit serious flaw number {} of the gateway today."
    )
    text = "\n".join(sentence.format(i) for i in range(12))
    assert LexRankSummarizer().summarize(text, language)


def archive(*names):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as bundle:
        for name in names:
            bundle.writestr(name, "x")
    return buffer.getvalue()


GOOD = archive("m/sentencepiece.model", "m/model/model.bin", "m/stanza/de/x.pt", "m/README.md")


def install(store, content, sha256=None, size=None, status=200):
    info = ModelInfo("fr", "1.9", size or len(content), sha256 or hashlib.sha256(content).hexdigest())

    async def main():
        handler = lambda request: httpx.Response(status, content=content)  # noqa: E731
        async with HttpFetcher(transport=httpx.MockTransport(handler)) as http:
            seen = []
            await store.install(http, info, lambda done, total: seen.append((done, total)))
            return seen

    return asyncio.run(main())


def test_install_model(tmp_path):
    store = ModelStore(tmp_path / "models")
    assert store.path("fr") is None and len(store.missing()) == 3
    assert install(store, GOOD)[-1] == (len(GOOD), len(GOOD))
    folder = store.path("fr")
    files = {p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file()}
    assert files == {"sentencepiece.model", "model/model.bin"}
    assert "fr" not in {m.language for m in store.missing()}
    store.remove()
    assert store.path("fr") is None


@pytest.mark.parametrize(
    ("content", "options", "error"),
    [
        (GOOD, {"sha256": "0" * 64}, ModelError),
        (GOOD, {"size": 10}, HttpError),
        (GOOD, {"status": 404}, HttpError),
        (archive("m/README.md"), {}, ModelError),
        (archive("m/sentencepiece.model", "m/model/.."), {}, ModelError),
    ],
)
def test_bad_downloads_leave_nothing_behind(tmp_path, content, options, error):
    with pytest.raises(error):
        install(ModelStore(tmp_path), content, **options)
    assert list(tmp_path.iterdir()) == []
