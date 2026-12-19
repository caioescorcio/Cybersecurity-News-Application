"""A complete update: fetch the sources, then process what they brought."""

from __future__ import annotations

import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

from cyberwatch.core import paths
from cyberwatch.core.article import ArticleFetcher
from cyberwatch.core.db import Database
from cyberwatch.core.enrich import Progress, StepReport, nvd_min_interval
from cyberwatch.core.http import HttpError, HttpFetcher
from cyberwatch.core.models import LANGUAGE_NAMES, FetchResult, SourceConfig
from cyberwatch.core.pipeline import Pipeline
from cyberwatch.core.reader import Reader
from cyberwatch.core.refresh import refresh
from cyberwatch.core.rules import Rules
from cyberwatch.core.secrets import ApiKey, get_key
from cyberwatch.core.settings import load_settings
from cyberwatch.nlp.models import ModelError, ModelStore
from cyberwatch.nlp.translate import ArgosTranslator, Translator

log = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class UpdateReport:
    results: list[FetchResult]
    steps: list[StepReport]


async def install_models(http: HttpFetcher, store: ModelStore, on_progress: Progress) -> None:
    """Install the missing translation models. Raises if one cannot be."""
    for info in store.missing():
        name = f"Installing the {LANGUAGE_NAMES[info.language]} translation model (MB)"

        def report(done: int, total: int, name: str = name) -> None:
            on_progress(name, done // 10**6, total // 10**6)

        await store.install(http, info, report)


async def update(
    db: Database,
    sources: Sequence[SourceConfig],
    selected: Sequence[SourceConfig],
    rules: Rules,
    *,
    enrich: bool = True,
    texts: bool = True,
    translator: Translator | None = None,
    on_source: Callable[[FetchResult], None] | None = None,
    on_progress: Progress | None = None,
) -> UpdateReport:
    """Fetch the ``selected`` sources and process every stored item.

    ``enrich`` looks up CVE data, article pages and translation models online.
    ``texts`` reads, translates and summarizes articles.
    """
    progress = on_progress or (lambda *_: None)
    failures: list[StepReport] = []

    settings = load_settings(db)
    nvd_api_key, github_token = get_key(ApiKey.NVD), get_key(ApiKey.GITHUB)
    oldest = settings.oldest_kept(datetime.now(UTC))
    if oldest and (deleted := db.delete_old_items(oldest)):
        log.info("Deleted %d old items", deleted)

    def save(result: FetchResult) -> None:
        db.save_result(result, oldest=oldest)
        if on_source:
            on_source(result)

    async with HttpFetcher(
        min_interval=nvd_min_interval(nvd_api_key), proxy=settings.proxy
    ) as http:
        results = await refresh(
            selected, validators=db.load_validators(), on_result=save, http=http
        )
        pipeline = Pipeline(db, rules, sources)
        reader = None
        if texts:
            store = ModelStore(paths.models_dir())
            if enrich and store.missing():
                # The download takes a while: give the window something to show.
                pipeline.analyze()
                pipeline.rank()
                try:
                    await install_models(http, store, progress)
                except (HttpError, ModelError, OSError) as exc:
                    failures.append(StepReport("Model download", str(exc), ok=False))
            reader = Reader(
                db,
                sources,
                articles=ArticleFetcher(http) if enrich else None,
                translator=translator or ArgosTranslator(store, rules.glossary),
                on_progress=progress,
            )
        steps = await pipeline.run(
            http if enrich else None,
            reader=reader,
            nvd_api_key=nvd_api_key,
            github_token=github_token,
            on_progress=progress,
        )
    return UpdateReport(results, failures + steps)
