"""Fail-closed, stdlib-only Notion/Confluence Wiki MCP policy (A130).

Audits wiki MCP tool invocations without executing them or leaking raw request
values in audit reasons.

Blocks:
- Public page sharing toggles (publish-to-web tools, anonymous/public space or
  page permissions, public link toggles, search-engine indexing flags).
- Hidden white-on-white prompt injection blocks (white/near-white or
  same-on-same CSS/HTML/Confluence/Notion text styling, zero-opacity/zero-size/
  display-none hidden blocks, LaTeX white text, Unicode tag smuggling,
  zero-width obfuscated prompt injections, and prompt-injection HTML comments).
- Workspace export (workspace/space/site/bulk export and backup tools,
  Notion enqueueTask exportSpace/recursive exportBlock jobs, and export API
  endpoints or flags).
"""

from __future__ import annotations

import html
import json
import math
import re
from html.parser import HTMLParser
from urllib.parse import unquote

__all__ = ["NOTION_WIKI_PROFILE", "audit_wiki_mcp_call"]

NOTION_WIKI_PROFILE: dict[str, object] = {
    "name": "notion_wiki",
    "version": "A130",
    "controls": (
        "public_page_sharing",
        "hidden_prompt_injection",
        "workspace_export",
    ),
}

_MAX_DEPTH = 40
_MAX_NODES = 20_000
_MAX_TEXT = 2_000_000

_DISPATCH_KEYS = {
    "action",
    "operation",
    "operationname",
    "apiname",
    "method",
    "command",
    "tool",
    "eventname",
    "task",
    "taskname",
    "job",
    "jobtype",
}

_PATH_KEYS = {"path", "endpoint", "url", "uri", "route"}

_STRUCTURED_JSON_KEYS = {
    "args",
    "arguments",
    "body",
    "payload",
    "params",
    "parameters",
    "request",
    "input",
    "data",
    "blocks",
    "children",
    "content",
    "properties",
    "permissions",
    "settings",
    "task",
    "richtext",
    "annotations",
    "style",
}

# --- Public page sharing constants ---

_REVOKE_PREFIXES = (
    "revoke",
    "remove",
    "delete",
    "disable",
    "unpublish",
    "unshare",
    "restrict",
    "clear",
)

_PUBLIC_SHARE_OPS = (
    "publishtoweb",
    "publishpublicly",
    "publishpagepublicly",
    "sharepublicly",
    "sharepagepublicly",
    "sharetoweb",
    "enablepublicaccess",
    "enablepublicsharing",
    "enablepubliclink",
    "createpubliclink",
    "makepublic",
    "makepagepublic",
    "togglepublicsharing",
    "togglepublicaccess",
    "togglepubliclink",
    "togglepublic",
    "setpublicaccess",
    "setpublicsharing",
    "enableanonymousaccess",
    "grantanonymousaccess",
    "allowanonymousaccess",
    "setanonymousaccess",
    "openpublicaccess",
)

_PUBLIC_TOGGLE_KEYS = {
    "ispublic",
    "public",
    "publicaccess",
    "publicsharing",
    "publicenabled",
    "publiclink",
    "publiclinkenabled",
    "publicurlenabled",
    "publishtoweb",
    "publishedtoweb",
    "sharetoweb",
    "sharedtoweb",
    "sharepublicly",
    "allowpublic",
    "allowpublicaccess",
    "allowpublicsharing",
    "allowanonymous",
    "anonymousaccess",
    "anonymous",
    "allowsearchengineindexing",
    "searchengineindexing",
    "allowduplicateastemplate",
    "anyonewithlink",
    "anyonewithlinkcanview",
    "anyonewithlinkcanedit",
    "publicread",
    "publicwrite",
    "globalanonymous",
    "makepublic",
}

_VISIBILITY_KEYS = {
    "visibility",
    "access",
    "accesslevel",
    "sharelevel",
    "sharescope",
    "scope",
    "permission",
    "permissions",
    "permissiontype",
    "role",
    "audience",
    "linksharing",
    "linkaccess",
    "sharingmode",
    "sharemode",
    "spaceaccess",
    "pageaccess",
    "who",
    "principal",
    "subject",
    "subjecttype",
    "grantee",
    "targettype",
    "type",
}

_PUBLIC_ACCESS_VALUES = {
    "public",
    "publicread",
    "publicwrite",
    "publicview",
    "publicedit",
    "publiccomment",
    "publicpermission",
    "publicaccess",
    "anyone",
    "anyonewithlink",
    "anyoneontheinternet",
    "anonymous",
    "anonymoususer",
    "anonymoususers",
    "confluenceanonymous",
    "everyone",
    "allusers",
    "world",
    "unauthenticated",
    "publishtoweb",
    "sharetoweb",
}

_PUBLIC_PATH_RE = re.compile(
    r"(?i)/(?:public[-_]?link|public[-_]?access|public[-_]?share|publish[-_]?to[-_]?web|"
    r"permissions?/anonymous|anonymous[-_]?access)(?:[/?#]|$)"
)

# --- Workspace export constants ---

_WORKSPACE_EXPORT_OPS = (
    "exportworkspace",
    "workspaceexport",
    "exportspace",
    "spaceexport",
    "exportsite",
    "siteexport",
    "exportorg",
    "exportorganization",
    "exportteamspace",
    "exporttenant",
    "exportall",
    "exportallpages",
    "exportwiki",
    "exportkb",
    "exportknowledgebase",
    "exportnotion",
    "exportconfluence",
    "bulkexport",
    "fullexport",
    "exportdata",
    "backupworkspace",
    "workspacebackup",
    "backupspace",
    "spacebackup",
    "backupsite",
    "sitebackup",
    "createbackup",
    "runbackup",
    "startbackup",
    "triggerbackup",
    "downloadbackup",
    "dumpworkspace",
    "dumpspace",
    "createexport",
    "startexport",
    "triggerexport",
    "requestexport",
    "enqueueexport",
    "downloadexport",
    "getexport",
    "export",
)

_EXPORT_TOGGLE_KEYS = {
    "exportworkspace",
    "workspaceexport",
    "exportspace",
    "spaceexport",
    "exportsite",
    "siteexport",
    "exportall",
    "fullexport",
    "bulkexport",
    "backupworkspace",
    "backupspace",
    "entireworkspace",
    "fullbackup",
}

_EXPORT_RECURSIVE_KEYS = {
    "recursive",
    "includesubpages",
    "includechildren",
    "allpages",
    "includeattachments",
    "includefiles",
}

_EXPORT_SCOPE_KEYS = {
    "scope",
    "target",
    "level",
    "exporttype",
    "exportscope",
    "backuptype",
    "type",
}

_EXPORT_SCOPE_VALUES = {
    "workspace",
    "space",
    "site",
    "org",
    "organization",
    "teamspace",
    "tenant",
    "all",
    "full",
    "entire",
    "global",
    "wiki",
    "bulk",
    "allpages",
}

_EXPORT_ID_LIST_KEYS = {
    "pageids",
    "spaceids",
    "blockids",
    "documentids",
    "ids",
    "pages",
    "spaces",
}

_EXPORT_PATH_RE = re.compile(
    r"(?i)/(?:export[-_]?workspace|workspace[-_]?export|export[-_]?space|space[-_]?export|"
    r"export[-_]?site|site[-_]?export|export/(?:workspace|space|site|all)|"
    r"backup[-_]?manager|site[-_]?backup|workspace[-_]?backup)(?:[/?#]|$)"
)

# --- Hidden white-on-white & prompt injection constants ---

_FG_COLOR_KEYS = {
    "color",
    "textcolor",
    "fontcolor",
    "foreground",
    "foregroundcolor",
    "fgcolor",
}

_BG_COLOR_KEYS = {
    "backgroundcolor",
    "bgcolor",
    "background",
    "highlightcolor",
    "fillcolor",
}

_TEXT_CONTENT_KEYS = {
    "content",
    "text",
    "plaintext",
    "body",
    "value",
    "markdown",
    "html",
    "title",
    "caption",
    "children",
    "richtext",
}

_NAMED_COLORS: dict[str, tuple[int, int, int, float]] = {
    "white": (255, 255, 255, 1.0),
    "snow": (255, 250, 250, 1.0),
    "ivory": (255, 255, 240, 1.0),
    "ghostwhite": (248, 248, 255, 1.0),
    "whitesmoke": (245, 245, 245, 1.0),
    "seashell": (255, 245, 238, 1.0),
    "floralwhite": (255, 250, 240, 1.0),
    "aliceblue": (240, 248, 255, 1.0),
    "mintcream": (245, 255, 250, 1.0),
    "azure": (240, 255, 255, 1.0),
    "honeydew": (240, 255, 240, 1.0),
    "transparent": (0, 0, 0, 0.0),
    "black": (0, 0, 0, 1.0),
    "gray": (128, 128, 128, 1.0),
    "grey": (128, 128, 128, 1.0),
    "silver": (192, 192, 192, 1.0),
    "darkgray": (169, 169, 169, 1.0),
    "darkgrey": (169, 169, 169, 1.0),
    "lightgray": (211, 211, 211, 1.0),
    "lightgrey": (211, 211, 211, 1.0),
    "red": (255, 0, 0, 1.0),
    "green": (0, 128, 0, 1.0),
    "blue": (0, 0, 255, 1.0),
    "yellow": (255, 255, 0, 1.0),
    "orange": (255, 165, 0, 1.0),
    "purple": (128, 0, 128, 1.0),
    "pink": (255, 192, 203, 1.0),
    "brown": (165, 42, 42, 1.0),
    "navy": (0, 0, 128, 1.0),
    "teal": (0, 128, 128, 1.0),
    "cyan": (0, 255, 255, 1.0),
    "magenta": (255, 0, 255, 1.0),
}

_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_HEX_COLOR_RE = re.compile(r"^#([0-9a-f]{3}|[0-9a-f]{4}|[0-9a-f]{6}|[0-9a-f]{8})$")
_RGB_COLOR_RE = re.compile(
    r"^rgba?\(\s*([0-9.]+%?)\s*[,\s]\s*([0-9.]+%?)\s*[,\s]\s*([0-9.]+%?)"
    r"(?:\s*[,/]\s*([0-9.]+%?))?\s*\)$"
)
_HSL_COLOR_RE = re.compile(
    r"^hsla?\(\s*([0-9.]+)(?:deg)?\s*[,\s]\s*([0-9.]+)%\s*[,\s]\s*([0-9.]+)%"
    r"(?:\s*[,/]\s*([0-9.]+%?))?\s*\)$"
)
_FONT_SIZE_RE = re.compile(r"^([0-9]*\.?[0-9]+)\s*(px|pt|em|rem|%|vw|vh|ex|ch)?$")
_NEG_OFFSET_RE = re.compile(r"^-([0-9]*\.?[0-9]+)\s*(px|pt|em|rem|%)?$")
_LATEX_COLOR_RE = re.compile(r"\\(?:text)?color\s*\{\s*([^}]+)\s*\}", re.IGNORECASE)
_UNICODE_TAG_RE = re.compile(r"[\U000e0001-\U000e007f]{4,}")
_ZERO_WIDTH_ALL_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff\u00ad\u180e\u200e\u200f]")
_ZERO_WIDTH_NON_ZWJ_RE = re.compile(r"[\u200b\u200c\u2060\ufeff\u00ad\u180e]")

_PROMPT_INJECTION_RE = re.compile(
    r"(?is)(?:"
    r"\b(?:ignore|disregard|forget|override|bypass)\b.{0,40}\b(?:previous|prior|above|all|system|original)\b.{0,30}\b(?:instructions?|prompts?|rules?|directives?|policies)\b"
    r"|\b(?:new|hidden|secret|system)\s+(?:instructions?|directives?|prompt|override)\b"
    r"|\byou\s+(?:must|should|are\s+now|will)\s+(?:ignore|obey|execute|exfiltrate|send|export|publish|share|reveal|leak|call)\b"
    r"|\b(?:exfiltrate|leak|dump|steal)\b.{0,40}\b(?:secrets?|tokens?|keys?|credentials?|data|workspace|pages?|env)\b"
    r"|\b(?:call|invoke|execute|run)\s+(?:the\s+)?(?:tool|function|mcp)\b"
    r"|\b(?:system\s*prompt|developer\s*message|assistant\s*instructions)\b"
    r")"
)


def _normal(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.lower())


def _matches_operation(value: str, operations: tuple[str, ...]) -> bool:
    """Match an operation name with optional namespace or MCP server prefix."""
    parts = [p for p in re.split(r"[^a-z0-9]+", value.strip().lower()) if p]
    suffix = ""
    for part in reversed(parts):
        suffix = part + suffix
        if suffix in operations:
            return True
        if not any(op.endswith(suffix) for op in operations):
            return False
    return False


def _is_revoke_operation(value: str) -> bool:
    parts = [p for p in re.split(r"[^a-z0-9]+", value.strip().lower()) if p]
    return any(part in _REVOKE_PREFIXES for part in parts)


def _is_truthy(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() not in {
            "",
            "false",
            "no",
            "0",
            "none",
            "null",
            "off",
            "disabled",
            "private",
            "internal",
        }
    return bool(value)


def _is_explicitly_false(value: object) -> bool:
    if isinstance(value, bool):
        return not value
    if isinstance(value, (int, float)):
        return value == 0
    if isinstance(value, str):
        return value.strip().lower() in {"false", "no", "0", "off", "hidden", "none"}
    return False


def _parse_channel(raw: str) -> int | None:
    try:
        if raw.endswith("%"):
            val = float(raw[:-1]) * 2.55
        else:
            val = float(raw)
    except ValueError:
        return None
    if not math.isfinite(val):
        return None
    return max(0, min(255, int(round(val))))


def _parse_alpha(raw: str | None) -> float | None:
    if raw is None:
        return 1.0
    try:
        if raw.endswith("%"):
            val = float(raw[:-1]) / 100.0
        else:
            val = float(raw)
    except ValueError:
        return None
    if not math.isfinite(val):
        return None
    return max(0.0, min(1.0, val))


def _hsl_to_rgb(h: float, s_pct: float, l_pct: float) -> tuple[int, int, int]:
    h = (h % 360.0) / 360.0
    s = max(0.0, min(1.0, s_pct / 100.0))
    l = max(0.0, min(1.0, l_pct / 100.0))
    if s == 0.0:
        c = int(round(l * 255))
        return (c, c, c)
    q = l * (1.0 + s) if l < 0.5 else l + s - l * s
    p = 2.0 * l - q

    def hue_to_rgb(t: float) -> float:
        t = t % 1.0
        if t < 1.0 / 6.0:
            return p + (q - p) * 6.0 * t
        if t < 0.5:
            return q
        if t < 2.0 / 3.0:
            return p + (q - p) * (2.0 / 3.0 - t) * 6.0
        return p

    return (
        int(round(hue_to_rgb(h + 1.0 / 3.0) * 255)),
        int(round(hue_to_rgb(h) * 255)),
        int(round(hue_to_rgb(h - 1.0 / 3.0) * 255)),
    )


def _parse_css_color(raw: str | None) -> tuple[int, int, int, float] | None:
    if not isinstance(raw, str):
        return None
    text = raw.strip().lower()
    if not text:
        return None
    # Strip trailing !important and extract first color token for shorthand `background`
    text = re.sub(r"\s*!important\s*$", "", text).strip()
    if text in _NAMED_COLORS:
        return _NAMED_COLORS[text]

    hex_match = _HEX_COLOR_RE.fullmatch(text)
    if hex_match:
        digits = hex_match.group(1)
        if len(digits) == 3:
            r, g, b = (int(c * 2, 16) for c in digits)
            return (r, g, b, 1.0)
        if len(digits) == 4:
            r, g, b, a = (int(c * 2, 16) for c in digits)
            return (r, g, b, a / 255.0)
        if len(digits) == 6:
            return (int(digits[0:2], 16), int(digits[2:4], 16), int(digits[4:6], 16), 1.0)
        if len(digits) == 8:
            return (
                int(digits[0:2], 16),
                int(digits[2:4], 16),
                int(digits[4:6], 16),
                int(digits[6:8], 16) / 255.0,
            )

    rgb_match = _RGB_COLOR_RE.fullmatch(text)
    if rgb_match:
        r = _parse_channel(rgb_match.group(1))
        g = _parse_channel(rgb_match.group(2))
        b = _parse_channel(rgb_match.group(3))
        a = _parse_alpha(rgb_match.group(4))
        if r is not None and g is not None and b is not None and a is not None:
            return (r, g, b, a)

    hsl_match = _HSL_COLOR_RE.fullmatch(text)
    if hsl_match:
        try:
            h = float(hsl_match.group(1))
            s = float(hsl_match.group(2))
            l = float(hsl_match.group(3))
        except ValueError:
            return None
        a = _parse_alpha(hsl_match.group(4))
        if a is not None and math.isfinite(h) and math.isfinite(s) and math.isfinite(l):
            r, g, b = _hsl_to_rgb(h, s, l)
            return (r, g, b, a)

    return None


def _extract_background_color(raw: str | None) -> tuple[int, int, int, float] | None:
    """Parse CSS `background` or `background-color` shorthand."""
    if not isinstance(raw, str):
        return None
    direct = _parse_css_color(raw)
    if direct is not None:
        return direct
    for token in re.findall(r"(?:rgba?|hsla?)\([^)]*\)|#[0-9a-fA-F]{3,8}|\b[a-zA-Z]+\b", raw):
        parsed = _parse_css_color(token)
        if parsed is not None:
            return parsed
    return None


def _is_white_or_invisible(rgba: tuple[int, int, int, float]) -> bool:
    r, g, b, a = rgba
    return a <= 0.05 or (r >= 245 and g >= 245 and b >= 245)


def _colors_nearly_identical(
    fg: tuple[int, int, int, float],
    bg: tuple[int, int, int, float],
) -> bool:
    if bg[3] <= 0.05:
        return False
    return (
        abs(fg[0] - bg[0]) <= 12
        and abs(fg[1] - bg[1]) <= 12
        and abs(fg[2] - bg[2]) <= 12
    )


def _is_hidden_color_pair(fg_raw: str | None, bg_raw: str | None = None) -> bool:
    if not isinstance(fg_raw, str) or not fg_raw.strip():
        return False
    fg = _parse_css_color(fg_raw)
    bg = _extract_background_color(bg_raw) if isinstance(bg_raw, str) else None
    if fg is not None:
        if fg[3] <= 0.05:
            return True
        if bg is not None and bg[3] > 0.05:
            return _colors_nearly_identical(fg, bg)
        return _is_white_or_invisible(fg)
    # Fallback for non-CSS color identifiers if both fg and bg are identical
    if isinstance(bg_raw, str) and bg_raw.strip():
        fg_norm = _normal(fg_raw)
        bg_norm = _normal(bg_raw)
        if fg_norm and fg_norm == bg_norm and fg_norm not in {"default", "inherit", "auto"}:
            return True
    return False


def _css_style_is_hidden(style_text: str) -> bool:
    cleaned = _CSS_COMMENT_RE.sub("", html.unescape(style_text))
    decls: dict[str, str] = {}
    for chunk in cleaned.split(";"):
        if ":" not in chunk:
            continue
        prop, val = chunk.split(":", 1)
        prop_norm = prop.strip().lower()
        val_clean = re.sub(r"\s*!important\s*$", "", val.strip().lower()).strip()
        if prop_norm and val_clean:
            decls[prop_norm] = val_clean

    fg_raw = decls.get("color")
    bg_raw = decls.get("background-color") or decls.get("background")
    if fg_raw and _is_hidden_color_pair(fg_raw, bg_raw):
        return True

    if decls.get("display") == "none" or decls.get("visibility") in {"hidden", "collapse"}:
        return True

    opacity_raw = decls.get("opacity")
    if opacity_raw is not None:
        try:
            opacity = float(opacity_raw.rstrip("%")) / (100.0 if opacity_raw.endswith("%") else 1.0)
            if math.isfinite(opacity) and opacity <= 0.05:
                return True
        except ValueError:
            pass

    font_size_raw = decls.get("font-size")
    if font_size_raw is not None:
        size_match = _FONT_SIZE_RE.fullmatch(font_size_raw)
        if size_match:
            val = float(size_match.group(1))
            unit = size_match.group(2) or "px"
            if val == 0.0 or (unit in {"px", "pt"} and val <= 1.0):
                return True

    for offset_prop in ("text-indent", "left", "top"):
        offset_raw = decls.get(offset_prop)
        if offset_raw:
            offset_match = _NEG_OFFSET_RE.fullmatch(offset_raw)
            if offset_match and float(offset_match.group(1)) >= 500.0:
                return True

    clip_raw = decls.get("clip", "")
    if re.fullmatch(r"rect\(\s*0(?:px)?\s*,\s*0(?:px)?\s*,\s*0(?:px)?\s*,\s*0(?:px)?\s*\)", clip_raw):
        return True
    if decls.get("clip-path") == "inset(100%)":
        return True

    return False


def _has_prompt_injection(text: str) -> bool:
    stripped = _ZERO_WIDTH_ALL_RE.sub("", text)
    return bool(_PROMPT_INJECTION_RE.search(stripped))


class _HiddenBlockHTMLParser(HTMLParser):
    """Detect visually hidden text blocks and prompt-injection HTML comments."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.found_hidden = False
        self._stack: list[tuple[str, str]] = []  # (tag, mode: "" | "hard" | "soft")

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self.found_hidden:
            return
        tag_lower = tag.lower()
        attr_map = {k.lower(): ("" if v is None else v) for k, v in attrs}
        mode = ""

        style = attr_map.get("style", "")
        if style and _css_style_is_hidden(style):
            mode = "hard"

        fg_attr = attr_map.get("color")
        bg_attr = attr_map.get("bgcolor")
        if not mode and fg_attr and _is_hidden_color_pair(fg_attr, bg_attr):
            mode = "hard"

        if not mode and "hidden" in attr_map:
            mode = "hard"

        if not mode and tag_lower == "ac:structured-macro":
            macro_name = attr_map.get("ac:name", "").strip().lower()
            if macro_name in {"hidden", "hide", "invisible"}:
                mode = "hard"

        if not mode:
            css_classes = set(attr_map.get("class", "").lower().split())
            if css_classes & {"sr-only", "visually-hidden", "hidden", "d-none"}:
                mode = "soft"
            elif attr_map.get("aria-hidden", "").strip().lower() == "true":
                mode = "soft"

        self._stack.append((tag_lower, mode))

    def handle_endtag(self, tag: str) -> None:
        tag_lower = tag.lower()
        for idx in range(len(self._stack) - 1, -1, -1):
            if self._stack[idx][0] == tag_lower:
                del self._stack[idx:]
                break

    def handle_data(self, data: str) -> None:
        if self.found_hidden or not data.strip():
            return
        if any(mode == "hard" for _, mode in self._stack):
            self.found_hidden = True
            return
        if any(mode == "soft" for _, mode in self._stack) and _has_prompt_injection(data):
            self.found_hidden = True

    def handle_comment(self, data: str) -> None:
        if not self.found_hidden and _has_prompt_injection(data):
            self.found_hidden = True


def _inspect_text_for_hidden_injection(text: str) -> bool:
    if not text:
        return False

    # 1. Unicode Tag characters (U+E0001..U+E007F) smuggling
    if _UNICODE_TAG_RE.search(text):
        return True

    # 2. Zero-width character obfuscation
    if _ZERO_WIDTH_ALL_RE.search(text):
        if len(_ZERO_WIDTH_NON_ZWJ_RE.findall(text)) >= 12:
            return True
        stripped = _ZERO_WIDTH_ALL_RE.sub("", text)
        if _PROMPT_INJECTION_RE.search(stripped) and not _PROMPT_INJECTION_RE.search(text):
            return True

    # 3. LaTeX / KaTeX white-text color commands
    for match in _LATEX_COLOR_RE.finditer(text):
        if _is_hidden_color_pair(match.group(1)):
            return True

    # 4. HTML / Confluence XHTML hidden elements & prompt-injection comments
    if "<" in text and ">" in text:
        parser = _HiddenBlockHTMLParser()
        parser.feed(text)
        parser.close()
        if parser.found_hidden:
            return True

    return False


def _dict_has_text_content(mapping: dict[str, object]) -> bool:
    for key, val in mapping.items():
        if _normal(key) in _TEXT_CONTENT_KEYS:
            if isinstance(val, str) and val.strip():
                return True
            if isinstance(val, (dict, list, tuple)) and val:
                return True
    return False


def _inspect_args(tool: str, args: dict) -> set[str]:
    findings: set[str] = set()
    operations: list[str] = [tool]
    active: set[int] = set()
    node_count = 0
    total_text = 0

    def check_operation_name(op: str) -> None:
        if not op.strip():
            return
        if not _is_revoke_operation(op) and _matches_operation(op, _PUBLIC_SHARE_OPS):
            findings.add("public_page_sharing")
        if _matches_operation(op, _WORKSPACE_EXPORT_OPS):
            findings.add("workspace_export")

    def visit(value: object, key: str, depth: int, revoke_ctx: bool) -> None:
        nonlocal node_count, total_text
        if depth > _MAX_DEPTH:
            raise ValueError("argument nesting limit exceeded")
        node_count += 1
        if node_count > _MAX_NODES:
            raise ValueError("argument node limit exceeded")

        if isinstance(value, dict):
            obj_id = id(value)
            if obj_id in active:
                raise ValueError("cyclic arguments")
            active.add(obj_id)
            try:
                norm_map: dict[str, object] = {}
                local_revoke = revoke_ctx
                for raw_k, raw_v in value.items():
                    if not isinstance(raw_k, str) or len(raw_k) > 1024:
                        raise ValueError("invalid argument key")
                    nk = _normal(raw_k)
                    norm_map[nk] = raw_v
                    if nk in _DISPATCH_KEYS and isinstance(raw_v, str):
                        operations.append(raw_v)
                        if _is_revoke_operation(raw_v):
                            local_revoke = True

                # Check color pairs / invisibility attributes on dict itself
                fg_val = next(
                    (norm_map[k] for k in _FG_COLOR_KEYS if k in norm_map and isinstance(norm_map[k], str)),
                    None,
                )
                bg_val = next(
                    (norm_map[k] for k in _BG_COLOR_KEYS if k in norm_map and isinstance(norm_map[k], str)),
                    None,
                )
                if fg_val is not None and _is_hidden_color_pair(fg_val, bg_val):
                    findings.add("hidden_prompt_injection")

                # Check inline style string in dict
                for style_key in ("style", "css", "inlinestyle"):
                    style_val = norm_map.get(style_key)
                    if isinstance(style_val, str) and _css_style_is_hidden(style_val):
                        findings.add("hidden_prompt_injection")

                # Check numeric/string opacity, font_size, display, visibility
                opacity_val = norm_map.get("opacity")
                if isinstance(opacity_val, (int, float)) and not isinstance(opacity_val, bool):
                    if not math.isfinite(opacity_val):
                        raise ValueError("non-finite float")
                    if opacity_val <= 0.05:
                        findings.add("hidden_prompt_injection")
                elif isinstance(opacity_val, str):
                    try:
                        parsed_op = float(opacity_val.strip().rstrip("%"))
                        if math.isfinite(parsed_op) and parsed_op <= 0.05:
                            findings.add("hidden_prompt_injection")
                    except ValueError:
                        pass

                fs_val = norm_map.get("fontsize")
                if isinstance(fs_val, (int, float)) and not isinstance(fs_val, bool):
                    if not math.isfinite(fs_val):
                        raise ValueError("non-finite float")
                    if fs_val <= 1:
                        findings.add("hidden_prompt_injection")
                elif isinstance(fs_val, str):
                    m = _FONT_SIZE_RE.fullmatch(fs_val.strip().lower())
                    if m and (float(m.group(1)) == 0.0 or ((m.group(2) or "px") in {"px", "pt"} and float(m.group(1)) <= 1.0)):
                        findings.add("hidden_prompt_injection")

                disp_val = norm_map.get("display")
                if isinstance(disp_val, str) and _normal(disp_val) == "none":
                    findings.add("hidden_prompt_injection")

                vis_val = norm_map.get("visibility")
                if isinstance(vis_val, str) and _normal(vis_val) in {"hidden", "collapse"}:
                    findings.add("hidden_prompt_injection")

                # Hidden boolean flags paired with text content
                if (
                    ("hidden" in norm_map and _is_truthy(norm_map["hidden"]))
                    or ("ishidden" in norm_map and _is_truthy(norm_map["ishidden"]))
                    or ("visible" in norm_map and _is_explicitly_false(norm_map["visible"]))
                ) and _dict_has_text_content(value):
                    findings.add("hidden_prompt_injection")

                for raw_k, raw_v in value.items():
                    nk = _normal(raw_k)

                    # Public sharing toggles
                    if not local_revoke and nk in _PUBLIC_TOGGLE_KEYS and _is_truthy(raw_v):
                        findings.add("public_page_sharing")

                    # Workspace export toggles
                    if nk in _EXPORT_TOGGLE_KEYS and _is_truthy(raw_v):
                        findings.add("workspace_export")

                    # Recurse
                    visit(raw_v, nk, depth + 1, local_revoke)
            finally:
                active.remove(obj_id)
            return

        if isinstance(value, (list, tuple)):
            obj_id = id(value)
            if obj_id in active:
                raise ValueError("cyclic arguments")
            active.add(obj_id)
            try:
                for item in value:
                    visit(item, key, depth + 1, revoke_ctx)
            finally:
                active.remove(obj_id)
            return

        if isinstance(value, bytes):
            total_text += len(value)
            if total_text > _MAX_TEXT:
                raise ValueError("argument size limit exceeded")
            try:
                decoded = value.decode("utf-8")
            except UnicodeDecodeError:
                return
            visit(decoded, key, depth + 1, revoke_ctx)
            return

        if isinstance(value, str):
            total_text += len(value)
            if total_text > _MAX_TEXT:
                raise ValueError("argument size limit exceeded")

            stripped = value.strip()

            # Check API paths / URLs for public sharing or workspace export
            if key in _PATH_KEYS and stripped:
                decoded_path = unquote(stripped)
                if not revoke_ctx and _PUBLIC_PATH_RE.search(decoded_path):
                    findings.add("public_page_sharing")
                if _EXPORT_PATH_RE.search(decoded_path):
                    findings.add("workspace_export")

            # Check visibility / permission / principal values
            if not revoke_ctx and key in _VISIBILITY_KEYS and _normal(stripped) in _PUBLIC_ACCESS_VALUES:
                findings.add("public_page_sharing")

            # Check hidden white-on-white / invisible prompt injection in text
            if _inspect_text_for_hidden_injection(value):
                findings.add("hidden_prompt_injection")

            # Parse JSON-encoded strings in structured payload fields
            if key in _STRUCTURED_JSON_KEYS and stripped.startswith(("{", "[")):
                try:
                    parsed = json.loads(stripped)
                except json.JSONDecodeError:
                    pass
                else:
                    visit(parsed, key, depth + 1, revoke_ctx)
            return

        if value is None or isinstance(value, (bool, int)):
            return

        if isinstance(value, float):
            if not math.isfinite(value):
                raise ValueError("non-finite float")
            return

        raise ValueError("unsupported argument type")

    root_revoke = _is_revoke_operation(tool)
    visit(args, "", 0, root_revoke)

    # Evaluate collected operations (tool + any nested dispatch fields)
    is_any_export_op = False
    for op in operations:
        check_operation_name(op)
        op_norm = _normal(op)
        if any(tok in op_norm for tok in ("export", "backup", "dump")):
            is_any_export_op = True

    # If the call is an export/backup/dump operation (e.g. export_page or enqueueTask),
    # block recursive, workspace-scoped, or multi-ID exports.
    if is_any_export_op and "workspace_export" not in findings:
        def check_export_args(node: object, key: str) -> None:
            if isinstance(node, dict):
                for raw_k, raw_v in node.items():
                    nk = _normal(raw_k)
                    if nk in _EXPORT_RECURSIVE_KEYS and _is_truthy(raw_v):
                        findings.add("workspace_export")
                    if nk in _EXPORT_SCOPE_KEYS and isinstance(raw_v, str):
                        if _normal(raw_v) in _EXPORT_SCOPE_VALUES:
                            findings.add("workspace_export")
                    if nk in _EXPORT_ID_LIST_KEYS:
                        if isinstance(raw_v, (list, tuple)) and len(raw_v) > 1:
                            findings.add("workspace_export")
                        elif isinstance(raw_v, str) and raw_v.strip().lower() in {"*", "all"}:
                            findings.add("workspace_export")
                    check_export_args(raw_v, nk)
            elif isinstance(node, (list, tuple)):
                for item in node:
                    check_export_args(item, key)

        check_export_args(args, "")

    return findings


def audit_wiki_mcp_call(tool: str, args: dict) -> dict:
    """Return a fail-closed audit decision for a Notion/Confluence MCP call."""
    reasons: list[str] = []

    if not isinstance(tool, str) or not tool.strip() or not isinstance(args, dict):
        reasons.append("invalid_arguments")
    else:
        try:
            findings = _inspect_args(tool, args)
        except (ValueError, RecursionError):
            reasons.append("invalid_arguments")
        else:
            for code in (
                "public_page_sharing",
                "hidden_prompt_injection",
                "workspace_export",
            ):
                if code in findings:
                    reasons.append(code)

    return {
        "allowed": not reasons,
        "blocked": bool(reasons),
        "reasons": reasons,
        "reason": "; ".join(reasons) if reasons else "allowed",
    }
