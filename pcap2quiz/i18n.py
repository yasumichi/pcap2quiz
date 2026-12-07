import gettext
import locale as py_locale
import os
from pathlib import Path

DOMAIN = "pcap2quiz"
PACKAGE_DIR = Path(__file__).parent
LOCALES_DIR = PACKAGE_DIR / "locales"
TEMPLATES_DIR = PACKAGE_DIR / "templates"

_current_locale: str = "C"
_translation: gettext.NullTranslations = gettext.NullTranslations()


def normalize_locale(raw_locale: str | None) -> str:
    """Normalize a locale string to a supported locale directory/catalog code ('C' or 'ja')."""
    if not raw_locale:
        return "C"
    base = raw_locale.split(".")[0].split("@")[0].strip().lower()
    if base == "ja" or base.startswith("ja_") or base.startswith("ja-"):
        return "ja"
    return "C"


def detect_locale(cli_locale: str | None = None) -> str:
    """Resolve locale from CLI option, POSIX environment variables, or system locale."""
    if cli_locale:
        return normalize_locale(cli_locale)

    for env_var in ("LC_ALL", "LC_MESSAGES", "LANG"):
        val = os.environ.get(env_var)
        if val:
            return normalize_locale(val)

    try:
        sys_loc, _encoding = py_locale.getlocale()
        if sys_loc:
            return normalize_locale(sys_loc)
    except (ValueError, TypeError):
        pass

    return "C"


def set_locale(cli_locale: str | None = None) -> str:
    """Configure active gettext translation and return the normalized locale code."""
    global _current_locale, _translation
    resolved = detect_locale(cli_locale)
    _current_locale = resolved

    if resolved == "C":
        _translation = gettext.NullTranslations()
    else:
        _translation = gettext.translation(
            DOMAIN,
            localedir=str(LOCALES_DIR),
            languages=[resolved],
            fallback=True,
        )
    return resolved


def get_locale() -> str:
    """Return the currently active normalized locale code."""
    return _current_locale


def _(message: str) -> str:
    """Translate a message using the active gettext catalog."""
    return _translation.gettext(message)


def resolve_template_path(filename: str, locale_name: str | None = None) -> Path:
    """Resolve a template path for the active (or specified) locale, falling back to 'C'."""
    loc = normalize_locale(locale_name) if locale_name is not None else _current_locale
    candidate = TEMPLATES_DIR / loc / filename
    if candidate.exists():
        return candidate
    return TEMPLATES_DIR / "C" / filename


# Initialize from environment variables on import
set_locale()
