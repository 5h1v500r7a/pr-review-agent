"""Clean model-written review text before it is posted.

Review comments are rendered as markdown on a public page. A prompt-injected model could be steered
into emitting an image or link whose URL carries stolen data, or into mass-@mentioning people.
This strips those channels deterministically instead of trusting the model not to emit them.
"""
import re
from urllib.parse import urlparse

ALLOWED_HOSTS = {"github.com", "www.github.com"}
MAX_COMMENT_LEN = 1500

_IMAGE = re.compile(r"!\[[^\]]*\]\([^)]*\)")
_MD_LINK = re.compile(r"\[([^\]]*)\]\(([^)\s]*)[^)]*\)")
_URL = re.compile(r"(?i)\b(?:https?|ftp|data|javascript)://[^\s)>\]]+|\bdata:[^\s)>\]]+")
_HTML_TAG = re.compile(r"</?[A-Za-z!][^>]*>")
_MENTION = re.compile(r"@(?=[A-Za-z0-9_-])")
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _host_ok(url: str) -> bool:
    try:
        return (urlparse(url).hostname or "").lower() in ALLOWED_HOSTS and urlparse(url).scheme == "https"
    except ValueError:
        return False


def sanitize_comment(text: str) -> str:
    text = _CTRL.sub("", str(text))
    text = _IMAGE.sub("[image removed]", text)
    text = _MD_LINK.sub(lambda m: m.group(0) if _host_ok(m.group(2)) else (m.group(1) or "[link removed]"), text)
    text = _URL.sub(lambda m: m.group(0) if _host_ok(m.group(0)) else "[link removed]", text)
    text = _HTML_TAG.sub("", text)
    text = _MENTION.sub("@\u200b", text)  # a zero-width space stops GitHub from pinging the user
    text = text.strip()
    if len(text) > MAX_COMMENT_LEN:
        text = text[: MAX_COMMENT_LEN - 1].rstrip() + "…"
    return text
