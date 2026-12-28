"""Unified application entrypoint with DI wiring, fail-fast checks, and SIGTERM handling.

Responsibility:
    Bootstraps all subsystems in deterministic order:
    1. Load & validate Settings (`config.yaml` + `.env` secrets)
    2. Configure Loguru + stdlib interception
    3. Load & parity-check YAML locales
    4. Initialize DatabaseManager (`SELECT 1`), RedisManager (`PING`), optional
       FernetVault, and managed `httpx.AsyncClient`
    5. Assemble Bot (supporting optional Local Bot API server for 2 GB files),
       Dispatcher, outer middleware pipeline, ScreenManager, BroadcastService,
       and `OpsApplication` (loopback MCP server, AsyncSSH pool, SudoGate,
       button-only ops router with ONLY `/start`)
    6. Start optional HealthServer and embedded APScheduler (15s automation tick)
    7. Run either polling or aiohttp webhook server with clean SIGTERM graceful shutdown

Invariants:
    - Never calls `bot.delete_webhook(drop_pending_updates=True)` during webhook shutdown
      so rolling deployments never drop incoming Telegram updates.
    - All resources (scheduler, ops MCP/SSH, health server, webhook runner,
      HTTP client, bot session, Redis, DB) are released deterministically in `finally`.

Dependencies:
    asyncio, pathlib, signal, sys, aiogram, aiohttp, httpx, loguru, bot_core.*.
"""

from __future__ import annotations

import asyncio
import signal
import sys
from pathlib import Path
from typing import Final

import httpx
from aiogram import Bot, Dispatcher
from aiogram.client.default import DefaultBotProperties
from aiogram.client.session.aiohttp import AiohttpSession
from aiogram.client.telegram import TelegramAPIServer
from aiogram.enums import ParseMode
from aiogram.webhook.aiohttp_server import SimpleRequestHandler, setup_application
from aiohttp import web
from loguru import logger

from bot_core import __version__
from bot_core.application.broadcast import BroadcastService
from bot_core.config.settings import Settings, load_settings
from bot_core.domain.exceptions import StartupValidationError
from bot_core.infrastructure.crypto.fernet import FernetVault
from bot_core.infrastructure.db.engine import DatabaseManager
from bot_core.infrastructure.health.server import HealthServer
from bot_core.infrastructure.redis.client import RedisManager
from bot_core.infrastructure.scheduler.runner import SchedulerManager
from bot_core.lexicon.loader import LexiconRegistry, load_lexicon
from bot_core.logging_setup import configure_logging
from bot_core.ops_bootstrap import OpsApplication
from bot_core.presentation.messaging.screen_manager import ScreenManager
from bot_core.presentation.middlewares import (
    AuthMiddleware,
    DbSessionMiddleware,
    InstantCallbackAckMiddleware,
    ThrottlingMiddleware,
    UserContextMiddleware,
)

_AUTOMATION_TICK_SEC: Final[int] = 15


def _install_signal_handlers(stop_event: asyncio.Event) -> None:
    """Registers SIGTERM and SIGINT handlers triggering graceful shutdown."""
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            logger.debug("Signal handler registration unsupported for {}", sig)


def _build_bot(settings: Settings) -> Bot:
    """Creates the aiogram Bot, routing via Local Bot API when configured."""
    token = settings.secrets.bot_token.get_secret_value()
    defaults = DefaultBotProperties(parse_mode=ParseMode.HTML)
    local_url = settings.telegram.local_api_url
    if local_url:
        logger.info("Using Local Telegram Bot API server at {}", local_url)
        session = AiohttpSession(
            api=TelegramAPIServer.from_base(local_url, is_local=True),
        )
        return Bot(token=token, session=session, default=defaults)
    return Bot(token=token, default=defaults)


async def _run_webhook(
    *,
    bot: Bot,
    dp: Dispatcher,
    settings: Settings,
    stop_event: asyncio.Event,
) -> None:
    """Starts the aiohttp webhook server and waits until `stop_event` is set."""
    webhook_url = f"{settings.webhook.base_url.rstrip('/')}{settings.webhook.path}"
    secret_token = (
        settings.secrets.webhook_secret.get_secret_value()
        if settings.secrets.webhook_secret is not None
        else None
    )
    await bot.set_webhook(url=webhook_url, secret_token=secret_token)
    logger.info("Webhook registered at {}", webhook_url)

    app = web.Application()
    handler = SimpleRequestHandler(
        dispatcher=dp,
        bot=bot,
        secret_token=secret_token,
    )
    handler.register(app, path=settings.webhook.path)
    setup_application(app, dp, bot=bot)

    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, host=settings.webhook.host, port=settings.webhook.port)
    await site.start()
    logger.info(
        "Webhook server listening on http://{}:{}{}",
        settings.webhook.host,
        settings.webhook.port,
        settings.webhook.path,
    )
    try:
        await stop_event.wait()
    finally:
        await runner.cleanup()
        logger.info("Webhook server stopped (webhook kept active for zero-downtime deploy)")


def _resolve_locales_dir() -> Path:
    """Resolves the locales directory cleanly regardless of current working directory."""
    cwd_locales = Path("locales")
    if cwd_locales.is_dir():
        return cwd_locales
    return Path(__file__).resolve().parents[2] / "locales"


def _build_dispatcher(
    *,
    settings: Settings,
    db_manager: DatabaseManager,
    redis_manager: RedisManager,
    lexicon: LexiconRegistry,
    screen_manager: ScreenManager,
    broadcast_service: BroadcastService,
    http_client: httpx.AsyncClient,
    vault: FernetVault | None,
    ops_app: OpsApplication,
) -> Dispatcher:
    """Assembles Dispatcher with DI bindings, outer middleware pipeline, and ops router."""
    dp = Dispatcher(storage=redis_manager.fsm_storage)
    dp["settings"] = settings
    dp["redis_client"] = redis_manager.client
    dp["lexicon"] = lexicon
    dp["screen_manager"] = screen_manager
    dp["broadcast_service"] = broadcast_service
    dp["http_client"] = http_client
    dp["vault"] = vault
    dp["ops_app"] = ops_app

    dp.update.outer_middleware(DbSessionMiddleware(db_manager.session_factory))
    dp.update.outer_middleware(
        UserContextMiddleware(
            settings=settings,
            redis_client=redis_manager.client,
            screen_manager=screen_manager,
        )
    )
    dp.update.outer_middleware(AuthMiddleware(settings))
    dp.update.outer_middleware(
        ThrottlingMiddleware(
            redis_client=redis_manager.client,
            throttling_settings=settings.throttling,
        )
    )
    dp.callback_query.middleware(InstantCallbackAckMiddleware())
    dp.include_router(ops_app.build_router())
    return dp


async def run_bot(settings: Settings) -> None:
    """Bootstraps all dependencies and runs the bot until shutdown."""
    configure_logging(settings.app.log_level, log_file=settings.app.log_file)
    logger.info("Starting {} v{}", settings.app.name, __version__)

    locales_dir = _resolve_locales_dir()
    lexicon = load_lexicon(
        locales_dir,
        languages=settings.telegram.supported_languages,
        default_language=settings.telegram.default_language,
    )

    vault: FernetVault | None = None
    if settings.secrets.encryption_key is not None:
        vault = FernetVault(settings.secrets.encryption_key.get_secret_value())
        logger.info("FernetVault initialized (ENCRYPTION_KEY active)")

    db_manager = DatabaseManager(
        settings.secrets.db_dsn.get_secret_value(),
        settings.database,
    )
    redis_manager = RedisManager(
        settings.secrets.redis_url.get_secret_value(),
        settings.redis,
    )
    http_client = httpx.AsyncClient(
        timeout=httpx.Timeout(15.0, connect=5.0),
        follow_redirects=True,
    )

    await db_manager.verify_connectivity()
    await redis_manager.verify_connectivity()

    bot = _build_bot(settings)
    screen_manager = ScreenManager(
        bot=bot,
        redis_client=redis_manager.client,
        session_factory=db_manager.session_factory,
        lexicon=lexicon,
    )
    broadcast_service = BroadcastService(
        bot=bot,
        session_factory=db_manager.session_factory,
    )
    ops_app = OpsApplication(
        bot=bot,
        settings=settings,
        lexicon=lexicon,
        session_factory=db_manager.session_factory,
        vault=vault,
    )

    dp = _build_dispatcher(
        settings=settings,
        db_manager=db_manager,
        redis_manager=redis_manager,
        lexicon=lexicon,
        screen_manager=screen_manager,
        broadcast_service=broadcast_service,
        http_client=http_client,
        vault=vault,
        ops_app=ops_app,
    )
    await ops_app.start()
    await ops_app.sync_commands()

    health_server: HealthServer | None = None
    if settings.health.enabled:
        health_server = HealthServer(
            bot=bot,
            db_manager=db_manager,
            redis_manager=redis_manager,
            host=settings.health.host,
            port=settings.health.port,
        )
        await health_server.start()

    scheduler_manager: SchedulerManager | None = None
    if settings.scheduler.enabled and not settings.scheduler.standalone_mode:
        scheduler_manager = SchedulerManager(settings.tz)
        scheduler_manager.scheduler.add_job(
            ops_app.tick_automations,
            trigger="interval",
            seconds=_AUTOMATION_TICK_SEC,
            id="ops_automation_tick",
            replace_existing=True,
            max_instances=1,
            coalesce=True,
        )
        scheduler_manager.start()

    stop_event = asyncio.Event()
    _install_signal_handlers(stop_event)

    try:
        if settings.webhook.enabled:
            await _run_webhook(bot=bot, dp=dp, settings=settings, stop_event=stop_event)
        else:
            await bot.delete_webhook(drop_pending_updates=True)
            logger.info("Starting long-polling mode")
            await dp.start_polling(bot, handle_signals=True)
    finally:
        if scheduler_manager is not None:
            scheduler_manager.shutdown()
        await ops_app.stop()
        if health_server is not None:
            await health_server.stop()
        await http_client.aclose()
        await bot.session.close()
        await redis_manager.close()
        await db_manager.dispose()
        logger.info("Graceful shutdown complete")


def main() -> None:
    """CLI entrypoint with fail-fast startup error reporting."""
    try:
        settings = load_settings()
        asyncio.run(run_bot(settings))
    except StartupValidationError as exc:
        logger.critical("Startup validation failed: {}", exc)
        sys.exit(1)
    except KeyboardInterrupt:
        logger.info("Stopped via KeyboardInterrupt")


if __name__ == "__main__":
    main()
