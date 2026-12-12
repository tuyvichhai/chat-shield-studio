from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import sqlite3
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Final

from dotenv import load_dotenv
from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.error import BadRequest
from telegram.ext import (
    Application,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

# ==============================================================================
# ១. ការកំណត់ និង LOG
# ==============================================================================
ទីតាំង_ដើម: Final[Path] = Path(__file__).resolve().parent
load_dotenv(ទីតាំង_ដើម / ".env")

ពេល_កំណត់_វិនាទី: Final[float] = 5.0

EXTENSION_លំនាំដើម: Final[set[str]] = {
    ".exe", ".dll", ".sys", ".scr", ".pif", ".com", ".bat", ".cmd",
    ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
    ".hta", ".jar", ".msi", ".msp", ".apk", ".iso", ".lnk", ".reg",
    ".rar", ".7z", ".ace", ".arj",
    ".ade", ".adp", ".bas", ".chm", ".cpl", ".crt", ".hlp", ".ins",
    ".isp", ".mda", ".mdb", ".mde", ".mdt", ".mdw", ".msc", ".msh",
    ".msh1", ".msh2", ".mshxml", ".ops", ".pcd", ".prf", ".prg", ".pst",
    ".scf", ".sct", ".shb", ".shs", ".url", ".vb", ".wsc",
}

ពាក្យ_សង្ស័យ_លំនាំដើម: Final[list[str]] = [
    "crack", "keygen", "patch", "loader", "activator", "hack", "virus", "trojan", "worm", "ransom"
]

WHITELIST_លំនាំដើម: Final[list[str]] = []


def បំបែក_លេខ_ADMIN(អត្ថបទ: str | None) -> frozenset[int]:
    if not អត្ថបទ:
        return frozenset()
    បញ្ជី: set[int] = set()
    for ផ្នែក in អត្ថបទ.split(","):
        ធាតុ = ផ្នែក.strip()
        if ធាតុ.isdigit():
            បញ្ជី.add(int(ធាតុ))
    return frozenset(បញ្ជី)


@dataclass(frozen=True)
class ការកំណត់:
    bot_token: str
    admin_user_ids: frozenset[int]
    database_path: Path
    logs_dir: Path

    def បង្កើត_FOLDER_ទាំងអស់(self) -> None:
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self.logs_dir.mkdir(parents=True, exist_ok=True)


def ផ្ទុក_ការកំណត់() -> ការកំណត់:
    return ការកំណត់(
        bot_token=os.getenv("BOT_TOKEN", "9232667567:AAF6idFFchkpuG-TU4szUr_9oQKlcHN_aCI").strip(),
        admin_user_ids=បំបែក_លេខ_ADMIN(os.getenv("ADMIN_USER_IDS")),
        database_path=ទីតាំង_ដើម / "database" / "antivirus.db",
        logs_dir=ទីតាំង_ដើម / "logs",
    )


def រៀបចំ_LOG(ថត_log: Path) -> logging.Logger:
    ថត_log.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("modern_chat_guard_kh")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    if not logger.handlers:
        ទម្រង់ = logging.Formatter("%(asctime)s | %(levelname)s | %(message)s", "%Y-%m-%d %H:%M:%S")
        fh = logging.FileHandler(ថត_log / "chat_guard.log", encoding="utf-8")
        fh.setFormatter(ទម្រង់)
        sh = logging.StreamHandler()
        sh.setFormatter(ទម្រង់)
        logger.addHandler(fh)
        logger.addHandler(sh)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("telegram.request").setLevel(logging.WARNING)
    return logger


# ==============================================================================
# ២. DATABASE គ្រប់គ្រងស្ថិតិ ប្រវត្តិ និង RULES (AUTO-MIGRATION ពេញលេញ)
# ==============================================================================
class គ្រប់គ្រង_DATABASE:
    def __init__(self, ទីតាំង_db: Path) -> None:
        self.ទីតាំង_db = ទីតាំង_db
        self._lock = asyncio.Lock()
        self._បង្កើត_តារាង()

    def _ភ្ជាប់(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.ទីតាំង_db, timeout=5.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _បង្កើត_តារាង(self) -> None:
        self.ទីតាំង_db.parent.mkdir(parents=True, exist_ok=True)
        with self._ភ្ជាប់() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL DEFAULT 0,
                    username TEXT,
                    chat_id INTEGER NOT NULL DEFAULT 0,
                    filename TEXT NOT NULL DEFAULT 'unknown_file',
                    file_size INTEGER NOT NULL DEFAULT 0,
                    sha256 TEXT NOT NULL DEFAULT '',
                    mime_type TEXT NOT NULL DEFAULT 'application/octet-stream',
                    verdict TEXT NOT NULL DEFAULT 'ALLOWED',
                    reason TEXT,
                    message_deleted INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL DEFAULT ''
                )
                """
            )

            cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(scans)").fetchall()
            }
            migrations: dict[str, str] = {
                "user_id": "INTEGER NOT NULL DEFAULT 0",
                "username": "TEXT",
                "chat_id": "INTEGER NOT NULL DEFAULT 0",
                "filename": "TEXT NOT NULL DEFAULT 'unknown_file'",
                "file_size": "INTEGER NOT NULL DEFAULT 0",
                "sha256": "TEXT NOT NULL DEFAULT ''",
                "mime_type": "TEXT NOT NULL DEFAULT 'application/octet-stream'",
                "verdict": "TEXT NOT NULL DEFAULT 'ALLOWED'",
                "reason": "TEXT",
                "message_deleted": "INTEGER NOT NULL DEFAULT 0",
                "created_at": "TEXT NOT NULL DEFAULT ''",
            }
            for col_name, col_def in migrations.items():
                if col_name not in cols:
                    conn.execute(f"ALTER TABLE scans ADD COLUMN {col_name} {col_def}")

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS bot_config (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
                """
            )
            conn.execute("INSERT OR IGNORE INTO bot_config (key, value) VALUES ('auto_delete', 'true')")
            conn.execute("INSERT OR IGNORE INTO bot_config (key, value) VALUES ('notify_delete', 'true')")
            conn.execute(
                "INSERT OR IGNORE INTO bot_config (key, value) VALUES ('extensions', ?)",
                (json.dumps(sorted(EXTENSION_លំនាំដើម)),),
            )
            conn.execute(
                "INSERT OR IGNORE INTO bot_config (key, value) VALUES ('keywords', ?)",
                (json.dumps(ពាក្យ_សង្ស័យ_លំនាំដើម),),
            )
            conn.execute(
                "INSERT OR IGNORE INTO bot_config (key, value) VALUES ('whitelist', ?)",
                (json.dumps(WHITELIST_លំនាំដើម),),
            )
            conn.commit()

    async def អាន_CONFIG(self, key: str, លំនាំដើម: Any) -> Any:
        async with self._lock:
            def _read() -> Any:
                with self._ភ្ជាប់() as conn:
                    row = conn.execute("SELECT value FROM bot_config WHERE key = ?", (key,)).fetchone()
                    if not row:
                        return លំនាំដើម
                    raw = row["value"]
                    if isinstance(លំនាំដើម, bool):
                        return raw.lower() == "true"
                    if isinstance(លំនាំដើម, (list, set)):
                        return json.loads(raw)
                    return raw

            return await asyncio.wait_for(asyncio.to_thread(_read), timeout=ពេល_កំណត់_វិនាទី)

    async def រក្សា_CONFIG(self, key: str, value: Any) -> None:
        raw = (
            json.dumps(value)
            if isinstance(value, (list, set))
            else ("true" if value is True else ("false" if value is False else str(value)))
        )
        async with self._lock:
            def _write() -> None:
                with self._ភ្ជាប់() as conn:
                    conn.execute(
                        """
                        INSERT INTO bot_config (key, value) VALUES (?, ?)
                        ON CONFLICT(key) DO UPDATE SET value = excluded.value
                        """,
                        (key, raw),
                    )
                    conn.commit()

            await asyncio.wait_for(asyncio.to_thread(_write), timeout=ពេល_កំណត់_វិនាទី)

    async def កត់ត្រា_សកម្មភាព(
        self,
        *,
        user_id: int,
        username: str | None,
        chat_id: int,
        filename: str,
        file_size: int,
        verdict: str,
        reason: str,
        message_deleted: bool,
        sha256: str = "fast-check",
        mime_type: str = "application/octet-stream",
    ) -> None:
        ពេលវេលា = datetime.now(timezone.utc).isoformat()
        async with self._lock:
            def _insert() -> None:
                with self._ភ្ជាប់() as conn:
                    conn.execute(
                        """
                        INSERT INTO scans (
                            user_id, username, chat_id, filename, file_size,
                            sha256, mime_type, verdict, reason, message_deleted, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            user_id,
                            username or "មិនស្គាល់",
                            chat_id,
                            filename,
                            file_size,
                            sha256,
                            mime_type,
                            verdict,
                            reason,
                            1 if message_deleted else 0,
                            ពេលវេលា,
                        ),
                    )
                    conn.commit()

            await asyncio.wait_for(asyncio.to_thread(_insert), timeout=ពេល_កំណត់_វិនាទី)

    async def យក_ស្ថិតិ(self, user_id: int) -> dict[str, Any]:
        async with self._lock:
            def _stats() -> dict[str, Any]:
                with self._ភ្ជាប់() as conn:
                    សរុប = conn.execute(
                        "SELECT COUNT(*) AS c FROM scans WHERE user_id = ?",
                        (user_id,),
                    ).fetchone()["c"]
                    បានលុប = conn.execute(
                        "SELECT COUNT(*) AS c FROM scans WHERE user_id = ? AND verdict = 'DELETED'",
                        (user_id,),
                    ).fetchone()["c"]
                    បរាជ័យលុប = conn.execute(
                        "SELECT COUNT(*) AS c FROM scans WHERE user_id = ? AND verdict = 'FAILED_DELETE'",
                        (user_id,),
                    ).fetchone()["c"]
                    អនុញ្ញាត = conn.execute(
                        "SELECT COUNT(*) AS c FROM scans WHERE user_id = ? AND verdict = 'ALLOWED'",
                        (user_id,),
                    ).fetchone()["c"]
                    ចុងក្រោយ = conn.execute(
                        """
                        SELECT COALESCE(filename, 'unknown_file') AS filename,
                               COALESCE(verdict, 'ALLOWED') AS verdict,
                               COALESCE(reason, 'មិនមានមូលហេតុ') AS reason
                        FROM scans WHERE user_id = ? ORDER BY id DESC LIMIT 1
                        """,
                        (user_id,),
                    ).fetchone()
                    return {
                        "total": សរុប,
                        "deleted": បានលុប,
                        "failed_delete": បរាជ័យលុប,
                        "allowed": អនុញ្ញាត,
                        "latest": dict(ចុងក្រោយ) if ចុងក្រោយ else None,
                    }

            return await asyncio.wait_for(asyncio.to_thread(_stats), timeout=ពេល_កំណត់_វិនាទី)

    async def យក_ប្រវត្តិ(self, user_id: int, ចំនួន: int = 8) -> list[dict[str, Any]]:
        async with self._lock:
            def _rows() -> list[dict[str, Any]]:
                with self._ភ្ជាប់() as conn:
                    rows = conn.execute(
                        """
                        SELECT COALESCE(filename, 'unknown_file') AS filename,
                               COALESCE(verdict, 'ALLOWED') AS verdict,
                               COALESCE(reason, 'មិនមានមូលហេតុ') AS reason
                        FROM scans WHERE user_id = ? ORDER BY id DESC LIMIT ?
                        """,
                        (user_id, ចំនួន),
                    ).fetchall()
                    return [dict(r) for r in rows]

            return await asyncio.wait_for(asyncio.to_thread(_rows), timeout=ពេល_កំណត់_វិនាទី)

    async def យក_ទិន្នន័យ_EXPORT(self, user_id: int, ចំនួន: int = 12) -> list[dict[str, Any]]:
        async with self._lock:
            def _all() -> list[dict[str, Any]]:
                with self._ភ្ជាប់() as conn:
                    rows = conn.execute(
                        """
                        SELECT id,
                               COALESCE(user_id, 0) AS user_id,
                               COALESCE(username, 'មិនស្គាល់') AS username,
                               COALESCE(chat_id, 0) AS chat_id,
                               COALESCE(filename, 'unknown_file') AS filename,
                               COALESCE(file_size, 0) AS file_size,
                               COALESCE(verdict, 'ALLOWED') AS verdict,
                               COALESCE(reason, 'មិនមានមូលហេតុ') AS reason,
                               COALESCE(message_deleted, 0) AS message_deleted,
                               COALESCE(created_at, '') AS created_at
                        FROM scans WHERE user_id = ? ORDER BY id DESC LIMIT ?
                        """,
                        (user_id, ចំនួន),
                    ).fetchall()
                    return [dict(r) for r in rows]

            return await asyncio.wait_for(asyncio.to_thread(_all), timeout=ពេល_កំណត់_វិនាទី)

    async def សម្អាត_ប្រវត្តិ(self, user_id: int) -> int:
        async with self._lock:
            def _clear() -> int:
                with self._ភ្ជាប់() as conn:
                    cur = conn.execute("DELETE FROM scans WHERE user_id = ?", (user_id,))
                    conn.commit()
                    return int(cur.rowcount)

            return await asyncio.wait_for(asyncio.to_thread(_clear), timeout=ពេល_កំណត់_វិនាទី)


# ==============================================================================
# ៣. មុខងារពិនិត្យ FILE (ត្រឹម ៥ វិនាទី)
# ==============================================================================
def ពិនិត្យ_FILE_គួរលុប(
    ឈ្មោះ_file: str | None,
    បញ្ជី_ext: set[str],
    បញ្ជី_ពាក្យ: list[str],
    បញ្ជី_whitelist: list[str] | None = None,
) -> tuple[bool, str]:
    if not ឈ្មោះ_file:
        return True, "File មិនមានឈ្មោះច្បាស់លាស់"

    ឈ្មោះ_តូច = ឈ្មោះ_file.strip().lower()
    for item in (បញ្ជី_whitelist or []):
        w = item.strip().lower()
        if w and (ឈ្មោះ_តូច == w or w in ឈ្មោះ_តូច):
            return False, f"ស្ថិតក្នុង Whitelist `{w}`"

    ext = Path(ឈ្មោះ_តូច).suffix

    if ext in បញ្ជី_ext:
        return True, f"Extension `{ext}` ស្ថិតក្នុងបញ្ជីហាមឃាត់"

    ផ្នែក = ឈ្មោះ_តូច.split(".")
    if len(ផ្នែក) >= 3 and f".{ផ្នែក[-1]}" in បញ្ជី_ext:
        return True, f"Double Extension បន្លំ `.{ផ្នែក[-2]}.{ផ្នែក[-1]}`"

    for ពាក្យ in បញ្ជី_ពាក្យ:
        if ពាក្យ and re.search(rf"\b{re.escape(ពាក្យ.lower())}\b", ឈ្មោះ_តូច):
            return True, f"ឈ្មោះមានពាក្យសង្ស័យ `{ពាក្យ}`"

    return False, "File អនុញ្ញាត"


# ==============================================================================
# ៤. UX/UI ទំនើប ស្អាត និងគួរឱ្យចង់ប្រើ
# ==============================================================================
async def _កែ_សារ_ដោយសុវត្ថិភាព(
    query: Any,
    text: str,
    reply_markup: InlineKeyboardMarkup | None = None,
    parse_mode: str = "Markdown",
    unchanged_toast: str = "ទិន្នន័យទាន់សម័យស្រាប់ហើយ ✅",
) -> None:
    try:
        await query.edit_message_text(
            text=text,
            reply_markup=reply_markup,
            parse_mode=parse_mode,
        )
        await query.answer()
    except BadRequest as exc:
        if "message is not modified" in str(exc).lower():
            await query.answer(unchanged_toast, show_alert=False)
        else:
            raise


def បង្កើត_ប៊ូតុង_ម៉ឺនុយ_ដើម(auto_delete: bool) -> InlineKeyboardMarkup:
    ស្ថានភាព_ប៊ូតុង = "🟢 កំពុងការពារ (បិទ)" if auto_delete else "🔴 បានផ្អាក (បើក)"
    return InlineKeyboardMarkup(
        [
            [
                InlineKeyboardButton(ស្ថានភាព_ប៊ូតុង, callback_data="toggle:autodelete"),
                InlineKeyboardButton("📊 ផ្ទាំងស្ថិតិ", callback_data="menu:dashboard"),
            ],
            [
                InlineKeyboardButton("📜 ប្រវត្តិលុប", callback_data="menu:history"),
                InlineKeyboardButton("📤 របាយការណ៍", callback_data="menu:export"),
            ],
            [
                InlineKeyboardButton("🧩 Extensions", callback_data="menu:ext"),
                InlineKeyboardButton("🔎 ពាក្យសង្ស័យ", callback_data="menu:kw"),
            ],
            [
                InlineKeyboardButton("✅ Whitelist", callback_data="menu:whitelist"),
                InlineKeyboardButton("⚙️ ការកំណត់", callback_data="menu:settings"),
            ],
            [
                InlineKeyboardButton("📖 ពាក្យបញ្ជា", callback_data="menu:help"),
                InlineKeyboardButton("ℹ️ អំពី Bot", callback_data="menu:about"),
            ],
        ]
    )


def បង្កើត_ប៊ូតុង_ត្រឡប់(refresh_target: str | None = None) -> InlineKeyboardMarkup:
    ជួរ: list[list[InlineKeyboardButton]] = []
    if refresh_target:
        ជួរ.append([InlineKeyboardButton("🔄 ធ្វើឱ្យទាន់សម័យ", callback_data=refresh_target)])
    ជួរ.append([InlineKeyboardButton("⬅️ ត្រឡប់ទៅម៉ឺនុយដើម", callback_data="menu:main")])
    return InlineKeyboardMarkup(ជួរ)


async def _កសាង_សារ_ម៉ឺនុយ_ដើម(
    db: គ្រប់គ្រង_DATABASE,
    user_id: int,
    ឈ្មោះ_អ្នកប្រើ: str,
) -> tuple[str, InlineKeyboardMarkup]:
    auto_delete = bool(await db.អាន_CONFIG("auto_delete", True))
    ស្ថិតិ = await db.យក_ស្ថិតិ(user_id=user_id)
    badge = "🟢 `ACTIVE`" if auto_delete else "🔴 `PAUSED`"
    អត្ថបទ = (
        "🛡️ *CHAT SHIELD STUDIO*\n"
        f"ស្ថានភាព៖ {badge}  •  ល្បឿន៖ *ត្រឹម ៥ វិនាទី*\n"
        "════════════════════════════\n"
        f"សួស្តី *{ឈ្មោះ_អ្នកប្រើ}*! ប្រព័ន្ធពិនិត្យ និងលុប File ស្វ័យប្រវត្តិក្នុង Chat/Group "
        "ដោយមិនចាំបាច់ផ្ញើចូល Bot ជាមុន។\n\n"
        "📌 *សង្ខេបរហ័ស (របស់អ្នក)*\n"
        f"• លុបបានសរុប៖ *{ស្ថិតិ['deleted']}* File\n"
        f"• ពិនិត្យសរុប៖ *{ស្ថិតិ['total']}* File\n"
        "• តម្រូវការក្នុង Group៖ *Admin + Delete messages*"
    )
    return អត្ថបទ, បង្កើត_ប៊ូតុង_ម៉ឺនុយ_ដើម(auto_delete)


async def បង្ហាញ_ម៉ឺនុយ_ដើម(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or not update.effective_user:
        return
    db: គ្រប់គ្រង_DATABASE = context.bot_data["db"]
    user_id = update.effective_user.id
    ឈ្មោះ = update.effective_user.first_name or "អ្នកប្រើ"
    អត្ថបទ, markup = await _កសាង_សារ_ម៉ឺនុយ_ដើម(db, user_id, ឈ្មោះ)
    await update.message.reply_text(text=អត្ថបទ, reply_markup=markup, parse_mode="Markdown")


async def បង្ហាញ_ជំនួយ_COMMAND(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message:
        return
    await update.message.reply_text(
        text=(
            "📖 *បញ្ជីពាក្យបញ្ជា CHAT SHIELD STUDIO*\n"
            "════════════════════════════\n"
            "• `/start` — បើកផ្ទាំងម៉ឺនុយដើម\n"
            "• `/addext .xyz` — បន្ថែម Extension លុប\n"
            "• `/delext .xyz` — ដក Extension ចេញ\n"
            "• `/addkw crack` — បន្ថែមពាក្យគន្លឹះសង្ស័យ\n"
            "• `/delkw crack` — ដកពាក្យគន្លឹះចេញ\n"
            "• `/whitelist report.rar` — អនុញ្ញាត File/ពាក្យ\n"
            "• `/unwhitelist report.rar` — ដកចេញពី Whitelist"
        ),
        reply_markup=បង្កើត_ប៊ូតុង_ត្រឡប់(),
        parse_mode="Markdown",
    )


async def បន្ថែម_EXTENSION_COMMAND(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message:
        return
    db: គ្រប់គ្រង_DATABASE = context.bot_data["db"]
    if not context.args:
        await update.message.reply_text("💡 ប្រើ៖ `/addext .xyz`", parse_mode="Markdown")
        return

    ext_ថ្មី = context.args[0].strip().lower()
    if not ext_ថ្មី.startswith("."):
        ext_ថ្មី = f".{ext_ថ្មី}"

    បញ្ជី = set(await db.អាន_CONFIG("extensions", sorted(EXTENSION_លំនាំដើម)))
    បញ្ជី.add(ext_ថ្មី)
    await db.រក្សា_CONFIG("extensions", sorted(បញ្ជី))
    await update.message.reply_text(f"✅ បានបន្ថែម `{ext_ថ្មី}` ចូលបញ្ជីលុបរួចរាល់។", parse_mode="Markdown")


async def លុប_EXTENSION_COMMAND(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message:
        return
    db: គ្រប់គ្រង_DATABASE = context.bot_data["db"]
    if not context.args:
        await update.message.reply_text("💡 ប្រើ៖ `/delext .xyz`", parse_mode="Markdown")
        return

    ext_ដក = context.args[0].strip().lower()
    if not ext_ដក.startswith("."):
        ext_ដក = f".{ext_ដក}"

    បញ្ជី = set(await db.អាន_CONFIG("extensions", sorted(EXTENSION_លំនាំដើម)))
    បញ្ជី.discard(ext_ដក)
    await db.រក្សា_CONFIG("extensions", sorted(បញ្ជី))
    await update.message.reply_text(f"🗑️ បានដក `{ext_ដក}` ចេញពីបញ្ជីលុបរួចរាល់។", parse_mode="Markdown")


async def បន្ថែម_ពាក្យ_COMMAND(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message:
        return
    db: គ្រប់គ្រង_DATABASE = context.bot_data["db"]
    if not context.args:
        await update.message.reply_text("💡 ប្រើ៖ `/addkw crack`", parse_mode="Markdown")
        return

    ពាក្យ_ថ្មី = " ".join(context.args).strip().lower()
    បញ្ជី = list(await db.អាន_CONFIG("keywords", ពាក្យ_សង្ស័យ_លំនាំដើម))
    if ពាក្យ_ថ្មី not in បញ្ជី:
        បញ្ជី.append(ពាក្យ_ថ្មី)
        await db.រក្សា_CONFIG("keywords", បញ្ជី)
    await update.message.reply_text(f"✅ បានបន្ថែមពាក្យសង្ស័យ `{ពាក្យ_ថ្មី}` រួចរាល់។", parse_mode="Markdown")


async def លុប_ពាក្យ_COMMAND(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message:
        return
    db: គ្រប់គ្រង_DATABASE = context.bot_data["db"]
    if not context.args:
        await update.message.reply_text("💡 ប្រើ៖ `/delkw crack`", parse_mode="Markdown")
        return

    ពាក្យ_ដក = " ".join(context.args).strip().lower()
    បញ្ជី = [p for p in await db.អាន_CONFIG("keywords", ពាក្យ_សង្ស័យ_លំនាំដើម) if p.lower() != ពាក្យ_ដក]
    await db.រក្សា_CONFIG("keywords", បញ្ជី)
    await update.message.reply_text(f"🗑️ បានដកពាក្យសង្ស័យ `{ពាក្យ_ដក}` ចេញរួចរាល់។", parse_mode="Markdown")


async def បន្ថែម_WHITELIST_COMMAND(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message:
        return
    db: គ្រប់គ្រង_DATABASE = context.bot_data["db"]
    if not context.args:
        await update.message.reply_text("💡 ប្រើ៖ `/whitelist report.rar`", parse_mode="Markdown")
        return

    ធាតុ_ថ្មី = " ".join(context.args).strip().lower()
    បញ្ជី = list(await db.អាន_CONFIG("whitelist", WHITELIST_លំនាំដើម))
    if ធាតុ_ថ្មី not in បញ្ជី:
        បញ្ជី.append(ធាតុ_ថ្មី)
        await db.រក្សា_CONFIG("whitelist", បញ្ជី)
    await update.message.reply_text(f"✅ បានបន្ថែម `{ធាតុ_ថ្មី}` ចូល Whitelist រួចរាល់។", parse_mode="Markdown")


async def លុប_WHITELIST_COMMAND(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message:
        return
    db: គ្រប់គ្រង_DATABASE = context.bot_data["db"]
    if not context.args:
        await update.message.reply_text("💡 ប្រើ៖ `/unwhitelist report.rar`", parse_mode="Markdown")
        return

    ធាតុ_ដក = " ".join(context.args).strip().lower()
    បញ្ជី = [w for w in await db.អាន_CONFIG("whitelist", WHITELIST_លំនាំដើម) if w.lower() != ធាតុ_ដក]
    await db.រក្សា_CONFIG("whitelist", បញ្ជី)
    await update.message.reply_text(f"🗑️ បានដក `{ធាតុ_ដក}` ចេញពី Whitelist រួចរាល់។", parse_mode="Markdown")


async def គ្រប់គ្រង_ប៊ូតុង(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    if not query or not query.from_user:
        return

    data = query.data or ""
    db: គ្រប់គ្រង_DATABASE = context.bot_data["db"]
    user_id = query.from_user.id
    ឈ្មោះ = query.from_user.first_name or "អ្នកប្រើ"

    auto_delete = bool(await db.អាន_CONFIG("auto_delete", True))
    notify_delete = bool(await db.អាន_CONFIG("notify_delete", True))
    បញ្ជី_ext = sorted(await db.អាន_CONFIG("extensions", sorted(EXTENSION_លំនាំដើម)))
    បញ្ជី_kw = list(await db.អាន_CONFIG("keywords", ពាក្យ_សង្ស័យ_លំនាំដើម))
    បញ្ជី_wl = list(await db.អាន_CONFIG("whitelist", WHITELIST_លំនាំដើម))

    if data == "menu:main":
        អត្ថបទ, markup = await _កសាង_សារ_ម៉ឺនុយ_ដើម(db, user_id, ឈ្មោះ)
        await _កែ_សារ_ដោយសុវត្ថិភាព(query, អត្ថបទ, markup)

    elif data == "toggle:autodelete":
        ថ្មី = not auto_delete
        await db.រក្សា_CONFIG("auto_delete", ថ្មី)
        អត្ថបទ, markup = await _កសាង_សារ_ម៉ឺនុយ_ដើម(db, user_id, ឈ្មោះ)
        await _កែ_សារ_ដោយសុវត្ថិភាព(query, អត្ថបទ, markup)

    elif data == "menu:dashboard":
        ស្ថិតិ = await db.យក_ស្ថិតិ(user_id=user_id)
        ចុងក្រោយ = ស្ថិតិ["latest"]
        ចុងក្រោយ_txt = f"`{ចុងក្រោយ['filename']}` ({ចុងក្រោយ['verdict']})" if ចុងក្រោយ else "មិនទាន់មាន"
        await _កែ_សារ_ដោយសុវត្ថិភាព(
            query,
            text=(
                "📊 *ផ្ទាំងស្ថិតិ (របស់អ្នក)*\n"
                "════════════════════════════\n"
                f"🗑️ *បានលុបជោគជ័យ:* `{ស្ថិតិ['deleted']}`\n"
                f"⚠️ *បរាជ័យលុប (ខ្វះសិទ្ធិ):* `{ស្ថិតិ['failed_delete']}`\n"
                f"📄 *File អនុញ្ញាត:* `{ស្ថិតិ['allowed']}`\n"
                f"📌 *ពិនិត្យសរុប:* `{ស្ថិតិ['total']}`\n"
                "────────────────────────────\n"
                f"🕒 *ចុងក្រោយ:* {ចុងក្រោយ_txt}"
            ),
            reply_markup=បង្កើត_ប៊ូតុង_ត្រឡប់(refresh_target="menu:dashboard"),
        )

    elif data == "menu:history":
        ជួរ = await db.យក_ប្រវត្តិ(user_id=user_id, ចំនួន=8)
        ខ្លឹមសារ = (
            "\n".join(
                f"{'🗑️' if r['verdict']=='DELETED' else '⚠️' if r['verdict']=='FAILED_DELETE' else '📄'} "
                f"`{r['filename']}` • _{r['verdict']}_"
                for r in ជួរ
            )
            if ជួរ
            else "_មិនទាន់មានប្រវត្តិរបស់គណនីអ្នកទេ។_"
        )
        markup = InlineKeyboardMarkup(
            [
                [
                    InlineKeyboardButton("🔄 Refresh", callback_data="menu:history"),
                    InlineKeyboardButton("🧹 សម្អាតប្រវត្តិខ្ញុំ", callback_data="action:clear_history"),
                ],
                [InlineKeyboardButton("⬅️ ត្រឡប់ទៅម៉ឺនុយដើម", callback_data="menu:main")],
            ]
        )
        await _កែ_សារ_ដោយសុវត្ថិភាព(
            query,
            text=f"📜 *ប្រវត្តិសកម្មភាពរបស់អ្នក (៨ ចុងក្រោយ)*\n════════════════════════════\n{ខ្លឹមសារ}",
            reply_markup=markup,
        )

    elif data == "action:clear_history":
        ចំនួន = await db.សម្អាត_ប្រវត្តិ(user_id=user_id)
        await _កែ_សារ_ដោយសុវត្ថិភាព(
            query,
            text=f"🧹 *សម្អាតរួចរាល់*\n════════════════════════════\nបានលុបប្រវត្តិរបស់អ្នកចំនួន *{ចំនួន}* កំណត់ត្រា។",
            reply_markup=បង្កើត_ប៊ូតុង_ត្រឡប់(),
        )

    elif data == "menu:ext":
        ext_preview = "  ".join(f"`{e}`" for e in បញ្ជី_ext[:24])
        await _កែ_សារ_ដោយសុវត្ថិភាព(
            query,
            text=(
                "🧩 *បញ្ជី EXTENSION លុបស្វ័យប្រវត្តិ*\n"
                "════════════════════════════\n"
                f"សរុប៖ *{len(បញ្ជី_ext)}* ប្រភេទ\n\n"
                f"{ext_preview}\n\n"
                "────────────────────────────\n"
                "💡 *បញ្ជាកែសម្រួល*\n"
                "• បន្ថែម៖ `/addext .xyz`\n"
                "• ដកចេញ៖ `/delext .xyz`"
            ),
            reply_markup=បង្កើត_ប៊ូតុង_ត្រឡប់(refresh_target="menu:ext"),
        )

    elif data == "menu:kw":
        kw_preview = "  ".join(f"`{k}`" for k in បញ្ជី_kw) if បញ្ជី_kw else "_មិនមាន_"
        await _កែ_សារ_ដោយសុវត្ថិភាព(
            query,
            text=(
                "🔎 *ពាក្យគន្លឹះគួរឱ្យសង្ស័យ*\n"
                "════════════════════════════\n"
                f"{kw_preview}\n\n"
                "────────────────────────────\n"
                "💡 *បញ្ជាកែសម្រួល*\n"
                "• បន្ថែម៖ `/addkw crack`\n"
                "• ដកចេញ៖ `/delkw crack`"
            ),
            reply_markup=បង្កើត_ប៊ូតុង_ត្រឡប់(refresh_target="menu:kw"),
        )

    elif data == "menu:whitelist":
        wl_preview = "  ".join(f"`{w}`" for w in បញ្ជី_wl) if បញ្ជី_wl else "_មិនទាន់មានធាតុក្នុង Whitelist_"
        await _កែ_សារ_ដោយសុវត្ថិភាព(
            query,
            text=(
                "✅ *បញ្ជី WHITELIST (អនុញ្ញាត)*\n"
                "════════════════════════════\n"
                f"{wl_preview}\n\n"
                "────────────────────────────\n"
                "💡 *បញ្ជាកែសម្រួល*\n"
                "• បន្ថែម៖ `/whitelist report.rar`\n"
                "• ដកចេញ៖ `/unwhitelist report.rar`"
            ),
            reply_markup=បង្កើត_ប៊ូតុង_ត្រឡប់(refresh_target="menu:whitelist"),
        )

    elif data == "menu:settings":
        markup = InlineKeyboardMarkup(
            [
                [
                    InlineKeyboardButton(
                        f"🔔 សារជូនដំណឹងពេលលុប: {'បើក ✅' if notify_delete else 'បិទ ❌'}",
                        callback_data="toggle:notify",
                    )
                ],
                [InlineKeyboardButton("⬅️ ត្រឡប់ទៅម៉ឺនុយដើម", callback_data="menu:main")],
            ]
        )
        await _កែ_សារ_ដោយសុវត្ថិភាព(
            query,
            text=(
                "⚙️ *ការកំណត់ប្រព័ន្ធ*\n"
                "════════════════════════════\n"
                f"• លុបស្វ័យប្រវត្តិ៖ `{'ON' if auto_delete else 'OFF'}`\n"
                f"• សារជូនដំណឹងក្នុង Chat៖ `{'ON' if notify_delete else 'OFF'}`\n"
                f"• កំណត់ម៉ោងពិនិត្យ៖ *ត្រឹម {int(ពេល_កំណត់_វិនាទី)} វិនាទី*"
            ),
            reply_markup=markup,
        )

    elif data == "toggle:notify":
        ថ្មី = not notify_delete
        await db.រក្សា_CONFIG("notify_delete", ថ្មី)
        await _កែ_សារ_ដោយសុវត្ថិភាព(
            query,
            text=f"🔔 បានប្តូរសារជូនដំណឹងពេលលុបទៅជា *{'បើក ✅' if ថ្មី else 'បិទ ❌'}*។",
            reply_markup=បង្កើត_ប៊ូតុង_ត្រឡប់(refresh_target="menu:settings"),
        )

    elif data == "menu:export":
        ទិន្នន័យ = await db.យក_ទិន្នន័យ_EXPORT(user_id=user_id, ចំនួន=12)
        if not ទិន្នន័យ:
            អត្ថបទ = "មិនទាន់មានទិន្នន័យរបស់អ្នកទេ។"
        else:
            ជួរ = [f"#{r['id']} | {r['username']} | {r['filename']} | {r['verdict']}" for r in ទិន្នន័យ]
            អត្ថបទ = "\n".join(ជួរ)
        await _កែ_សារ_ដោយសុវត្ថិភាព(
            query,
            text=(
                "📤 *របាយការណ៍របស់អ្នក (១២ ចុងក្រោយ)*\n"
                "════════════════════════════\n"
                f"```\n{អត្ថបទ}\n```"
            ),
            reply_markup=បង្កើត_ប៊ូតុង_ត្រឡប់(refresh_target="menu:export"),
        )

    elif data == "menu:help":
        await _កែ_សារ_ដោយសុវត្ថិភាព(
            query,
            text=(
                "📖 *បញ្ជីពាក្យបញ្ជា*\n"
                "════════════════════════════\n"
                "• `/start` — ម៉ឺនុយដើម\n"
                "• `/addext .xyz` | `/delext .xyz`\n"
                "• `/addkw crack` | `/delkw crack`\n"
                "• `/whitelist file.rar` | `/unwhitelist file.rar`"
            ),
            reply_markup=បង្កើត_ប៊ូតុង_ត្រឡប់(),
        )

    elif data == "menu:about":
        await _កែ_សារ_ដោយសុវត្ថិភាព(
            query,
            text=(
                "ℹ️ *អំពី Bot*\n"
                "════════════════════════════\n"
                "• *អ្នកបង្កើត:* ធ្វើដោយ admin Tuy Vichhaii\n"
                "• *ជំនាន់:* Version1"
            ),
            reply_markup=បង្កើត_ប៊ូតុង_ត្រឡប់(),
        )


def _ទាញ_ឈ្មោះ_និង_ទំហំ_FILE(message: Any) -> tuple[str | None, int, str]:
    if message.document:
        return (
            message.document.file_name,
            message.document.file_size or 0,
            message.document.mime_type or "application/octet-stream",
        )
    if message.video:
        return (
            message.video.file_name or message.caption,
            message.video.file_size or 0,
            message.video.mime_type or "video/mp4",
        )
    if message.audio:
        return (
            message.audio.file_name or message.caption,
            message.audio.file_size or 0,
            message.audio.mime_type or "audio/mpeg",
        )
    return None, 0, "application/octet-stream"


def _ការពារ_សារ_ស្ទួន(context: ContextTypes.DEFAULT_TYPE, chat_id: int, message_id: int) -> bool:
    seen: dict[tuple[int, int], float] = context.bot_data.setdefault("seen_messages", {})
    now = time.monotonic()
    expired = [k for k, ts in seen.items() if now - ts > 60.0]
    for k in expired:
        seen.pop(k, None)
    key = (chat_id, message_id)
    if key in seen:
        return True
    seen[key] = now
    return False


async def ស្កេន_និង_លុប_ក្នុង_CHAT_ត្រឹម_៥_វិនាទី(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    message = update.message
    if not message or not update.effective_user:
        return

    ឈ្មោះ_file, ទំហំ_file, mime_type = _ទាញ_ឈ្មោះ_និង_ទំហំ_FILE(message)
    if ឈ្មោះ_file is None and not message.document:
        return

    if _ការពារ_សារ_ស្ទួន(context, message.chat_id, message.message_id):
        return

    db: គ្រប់គ្រង_DATABASE = context.bot_data["db"]
    logger: logging.Logger = context.bot_data["logger"]

    ឈ្មោះ_បង្ហាញ = ឈ្មោះ_file or "unknown_file"
    user_id = update.effective_user.id
    username = update.effective_user.username or update.effective_user.first_name
    chat_id = message.chat_id

    auto_delete = bool(await db.អាន_CONFIG("auto_delete", True))
    notify_delete = bool(await db.អាន_CONFIG("notify_delete", True))
    បញ្ជី_ext = set(await db.អាន_CONFIG("extensions", sorted(EXTENSION_លំនាំដើម)))
    បញ្ជី_kw = list(await db.អាន_CONFIG("keywords", ពាក្យ_សង្ស័យ_លំនាំដើម))
    បញ្ជី_wl = list(await db.អាន_CONFIG("whitelist", WHITELIST_លំនាំដើម))

    ត្រូវលុប, មូលហេតុ = ពិនិត្យ_FILE_គួរលុប(ឈ្មោះ_file, បញ្ជី_ext, បញ្ជី_kw, បញ្ជី_wl)
    if not ត្រូវលុប:
        try:
            await db.កត់ត្រា_សកម្មភាព(
                user_id=user_id,
                username=username,
                chat_id=chat_id,
                filename=ឈ្មោះ_បង្ហាញ,
                file_size=ទំហំ_file,
                verdict="ALLOWED",
                reason=មូលហេតុ,
                message_deleted=False,
                mime_type=mime_type,
            )
        except Exception as exc:
            logger.warning("កត់ត្រា ALLOWED បរាជ័យ: %s", exc)
        return

    if not auto_delete:
        return

    បានលុប = False
    try:
        await asyncio.wait_for(message.delete(), timeout=ពេល_កំណត់_វិនាទី)
        បានលុប = True
    except Exception as exc:
        logger.warning("មិនអាចលុបសារក្នុង 5s (chat=%s): %s", chat_id, exc)

    try:
        await db.កត់ត្រា_សកម្មភាព(
            user_id=user_id,
            username=username,
            chat_id=chat_id,
            filename=ឈ្មោះ_បង្ហាញ,
            file_size=ទំហំ_file,
            verdict="DELETED" if បានលុប else "FAILED_DELETE",
            reason=មូលហេតុ,
            message_deleted=បានលុប,
            mime_type=mime_type,
        )
    except Exception as exc:
        logger.warning("កត់ត្រា database បរាជ័យ: %s", exc)

    if not notify_delete and បានលុប:
        return

    សារ_ជូនដំណឹង = (
        "🛡️ *CHAT SHIELD • បានលុប FILE (≤ ៥ វិនាទី)*\n"
        "════════════════════════════\n"
        f"• *File:* `{ឈ្មោះ_បង្ហាញ}`\n"
        f"• *អ្នកផ្ញើ:* `{username}`\n"
        f"• *មូលហេតុ:* {មូលហេតុ}\n"
        f"• *ស្ថានភាព:* {'បានលុបចោល ✅' if បានលុប else 'ខ្វះសិទ្ធិលុប (តាំង Bot ជា Admin + Delete messages)'}"
    )

    try:
        if បានលុប:
            await asyncio.wait_for(
                context.bot.send_message(chat_id=chat_id, text=សារ_ជូនដំណឹង, parse_mode="Markdown"),
                timeout=ពេល_កំណត់_វិនាទី,
            )
        else:
            await asyncio.wait_for(
                message.reply_text(សារ_ជូនដំណឹង, parse_mode="Markdown"),
                timeout=ពេល_កំណត់_វិនាទី,
            )
    except Exception as exc:
        logger.warning("ផ្ញើសារជូនដំណឹងបរាជ័យ: %s", exc)


async def គ្រប់គ្រង_ERROR_ទូទៅ(update: object, context: ContextTypes.DEFAULT_TYPE) -> None:
    logger: logging.Logger | None = context.bot_data.get("logger")
    err = context.error
    if logger:
        if isinstance(err, BadRequest) and "message is not modified" in str(err).lower():
            return
        if "getaddrinfo failed" in str(err) or "ConnectError" in type(err).__name__:
            logger.warning("បាត់បង់ការតភ្ជាប់អ៊ីនធឺណិត / DNS ទៅ Telegram API (កំពុងព្យាយាមម្ដងទៀត)។")
        else:
            logger.error("Unhandled error: %s", err)


# ==============================================================================
# ៥. ចំណុចចាប់ផ្តើមកម្មវិធី (MAIN)
# ==============================================================================
def បង្កើត_APPLICATION() -> Application:
    cfg = ផ្ទុក_ការកំណត់()
    if not cfg.bot_token:
        raise RuntimeError("មិនទាន់មាន BOT_TOKEN ទេ។")

    cfg.បង្កើត_FOLDER_ទាំងអស់()
    logger = រៀបចំ_LOG(cfg.logs_dir)

    app = Application.builder().token(cfg.bot_token).build()
    app.bot_data["settings"] = cfg
    app.bot_data["db"] = គ្រប់គ្រង_DATABASE(cfg.database_path)
    app.bot_data["logger"] = logger

    app.add_handler(CommandHandler("start", បង្ហាញ_ម៉ឺនុយ_ដើម))
    app.add_handler(CommandHandler("help", បង្ហាញ_ជំនួយ_COMMAND))
    app.add_handler(CommandHandler("addext", បន្ថែម_EXTENSION_COMMAND))
    app.add_handler(CommandHandler("delext", លុប_EXTENSION_COMMAND))
    app.add_handler(CommandHandler("addkw", បន្ថែម_ពាក្យ_COMMAND))
    app.add_handler(CommandHandler("delkw", លុប_ពាក្យ_COMMAND))
    app.add_handler(CommandHandler("whitelist", បន្ថែម_WHITELIST_COMMAND))
    app.add_handler(CommandHandler("unwhitelist", លុប_WHITELIST_COMMAND))
    app.add_handler(CallbackQueryHandler(គ្រប់គ្រង_ប៊ូតុង))
    app.add_handler(
        MessageHandler(
            filters.Document.ALL | filters.VIDEO | filters.AUDIO,
            ស្កេន_និង_លុប_ក្នុង_CHAT_ត្រឹម_៥_វិនាទី,
        )
    )
    app.add_error_handler(គ្រប់គ្រង_ERROR_ទូទៅ)
    return app


def main() -> None:
    app = បង្កើត_APPLICATION()
    print("Chat Shield Studio (Version1 | ត្រឹម ៥ វិនាទី) កំពុងដំណើរការ...")
    app.run_polling(allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    main()
