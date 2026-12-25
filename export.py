#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""牛逼How 静态导出器（仅使用 Python 标准库）。

用法:
    python3 export.py --source SOURCE --out site

只读取:
    SOURCE/data/questions.json
    SOURCE/runs/<run-id>/state.json
    SOURCE/runs/<run-id>/artifacts/{01..06}.md
    SOURCE/runs/<run-id>/artifacts/03-sources.json（可选）

不会打开 inputs/、logs/，也不会递归读取 artifacts/ 下的其他文件。
内容复用原文，不调用模型、不联网、不重新生成或扩写正文。
"""

from __future__ import annotations

import argparse
import html
import json
import math
import os
import re
import shutil
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlsplit


SITE_NAME = "牛逼How"

MD_FILES = (
    "01-clarify.md",
    "02-practitioners.md",
    "03-research.md",
    "04-synthesis.md",
    "05-final-context.md",
    "06-guide.md",
)

# (step number, markdown filename, short Chinese label)
STEP_DEFS = (
    ("01", "01-clarify.md", "澄清"),
    ("02", "02-practitioners.md", "从业者"),
    ("03", "03-research.md", "研究"),
    ("04", "04-synthesis.md", "综合"),
    ("05", "05-final-context.md", "最终上下文"),
    ("06", "06-guide.md", "指南"),
)

CATEGORY_ORDER = ("credential", "email", "phone", "private-path", "internal-marker")


class ExportError(Exception):
    """可安全展示给用户的导出错误（消息中不包含内容命中值）。"""


class ContentBlocked(Exception):
    """发现需要人工检查的内容；不更新输出目录。"""

    def __init__(self, issues):
        super().__init__("content blocked")
        self.issues = issues


# ---------------------------------------------------------------------------
# 敏感模式与内部标记检测
# ---------------------------------------------------------------------------

# 只遮盖 http(s) 链接，用于邮箱/电话/私有路径/内部标记检测，避免误伤普通 URL 路径。
# 不用于凭证格式检测：URL 查询串或 userinfo 中也可能夹带凭证。
URL_MASK_RE = re.compile(
    r"""(?i)https?://[^\s<>"'\u3000，。；：！？、（）【】《》「」『』“”‘’)\]}]+"""
)

EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}(?![A-Za-z0-9.-])"
)

PHONE_PATTERNS = (
    # 中国大陆手机号，可带 +86 与空格/连字符分隔
    re.compile(r"(?<!\d)(?:\+?86[-\s]?)?1[3-9]\d[-\s]?\d{4}[-\s]?\d{4}(?!\d)"),
    # 400 / 800 服务号码
    re.compile(r"(?<!\d)[48]00[-\s]?\d{3}[-\s]?\d{4}(?!\d)"),
    # 带区号的固定电话（必须有分隔符）
    re.compile(r"(?<!\d)0\d{2,3}[-\s]\d{7,8}(?:-\d{1,6})?(?!\d)"),
    # 括号区号：(010) 12345678、(555) 123-4567、+1 (415) 555-2671
    re.compile(
        r"(?<!\d)(?:\+\d{1,3}[-\s]?)?\(\d{2,4}\)[-\s]?\d{3,4}[-\s]?\d{3,4}(?!\d)"
    ),
    # 常见 3-3-4 分隔号码：555-123-4567 / 555.123.4567
    re.compile(r"(?<!\d)\d{3}[-\s.]\d{3}[-\s.]\d{4}(?!\d)"),
    # 国际号码，例如 +1 415 555 2671
    re.compile(r"(?<!\d)\+\d{1,3}[-\s]\d{2,4}[-\s]\d{3,4}[-\s]\d{3,4}(?!\d)"),
)

PRIVATE_PATH_PATTERNS = (
    # macOS / Linux 用户目录与常见私有工作目录
    re.compile(
        r"""(?<![A-Za-z0-9_])/(?:Users|home|root|workspace)/[^\s<>"'`]+"""
    ),
    # 临时目录、系统私有目录、挂载卷
    re.compile(
        r"""(?<![A-Za-z0-9_])/(?:private/(?:tmp|var|Users|home)|tmp|var/folders|Volumes|mnt)/[^\s<>"'`]+"""
    ),
    # Windows 反斜杠绝对路径（含 C:\Users\...）
    re.compile(r"""(?<![A-Za-z0-9])[A-Za-z]:\\[^\s<>"']+"""),
    # Windows 正斜杠用户目录
    re.compile(r"""(?i)(?<![A-Za-z0-9])[A-Za-z]:/(?:Users|Documents and Settings)/[^\s<>"']+"""),
    # 本地 file:// URI
    re.compile(r"""(?i)\bfile://[^\s<>"']*"""),
)

# 高置信度凭证格式
CREDENTIAL_PATTERNS = (
    re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
    re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"\b(?:glpat|npm)[-_][A-Za-z0-9_-]{16,}\b"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]{16,}=*"),
    re.compile(r"(?i)\bBasic\s+[A-Za-z0-9+/]{16,}={0,2}"),
    # 任意 URI scheme 中携带 user:pass@ 的 userinfo
    re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@[^\s/]+"),
)

# key = value / key: value 形式的凭证赋值
CREDENTIAL_KEY_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9_])(?:"""
    r"""aws[_-]?secret[_-]?access[_-]?key|secret[_-]?access[_-]?key|"""
    r"""client[_-]?secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|"""
    r"""refresh[_-]?token|id[_-]?token|session[_-]?token|secret[_-]?key|"""
    r"""private[_-]?key|access[_-]?key(?:[_-]?id)?|passphrase|password|passwd|pwd|"""
    r"""token|secret|密码|口令|密钥|令牌"""
    r""")(?![A-Za-z0-9_])[\s*_`"'”’\]]{0,4}[:：=][\s*_`]{0,4}"""
)

PLACEHOLDER_VALUES = {
    "password",
    "passwd",
    "secret",
    "token",
    "apikey",
    "api_key",
    "example",
    "example_key",
    "changeme",
    "change_me",
    "redacted",
    "placeholder",
    "none",
    "null",
    "true",
    "false",
    "undefined",
}

PROGRAM_RESIDUE_RE = re.compile(
    r"(?:来源表|状态块)\s*[（(][^）)\n]{0,100}程序"
    r"|程序核验短摘录"
    r"|(?:程序按|程序自动)[^\n]{0,30}(?:生成|输出|写入)"
    r"|(?:由|经)\s*程序(?:自动)?生成(?:的)?(?:附录|状态|来源|短摘录|标记)"
)

BRACKET_INTERNAL_RE = re.compile(
    r"[\[【]\s*(?:内部|internal|未经审查|未审核|未复核|unreviewed|草稿|draft|待审|待核)"
    r"[^\]】\n]{0,40}[\]】]",
    re.IGNORECASE,
)

STRONG_INTERNAL_RE = re.compile(
    r"仅限内部|仅供内部|内部(?:资料|使用|备注)\s*[:：]|内部\s*[:：]|未经审查\s*[:：]"
    r"|请勿外传|严禁外传|不得外传"
    r"|INTERNAL\s+ONLY|(?<![A-Za-z])INTERNAL\s*[:：]"
    r"|DO\s+NOT\s+(?:PUBLISH|DISTRIBUTE|SHARE)|NOT\s+FOR\s+DISTRIBUTION",
    re.IGNORECASE,
)

PROGRAM_HEADING_RE = re.compile(r"(?m)^ {0,3}#{1,6}[^\n]{0,100}程序(?:按|核验|生成|自动)")

PLACEHOLDER_MARKER_RE = re.compile(r"(?<![A-Za-z0-9_])(?:TODO|FIXME|TBD)(?![A-Za-z0-9_])")

RUN_METADATA_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(?:run[_-]?id|artifact[_-]?path|trace[_-]?id)\s*[:=]"
    r"|(?:^|[^A-Za-z0-9_.-])artifacts/(?:0[1-6]-(?:clarify|practitioners|research|synthesis|final-context|guide)\.md|03-sources\.json)"
    r"|(?<![A-Za-z0-9_.-])(?:03-sources\.json|state\.json)(?![A-Za-z0-9_.-])"
)


def _mask_urls(text: str) -> str:
    return URL_MASK_RE.sub(lambda m: " " * len(m.group(0)), text)


def _looks_like_secret_value(value: str) -> bool:
    """尽量识别真实凭证值；明显占位符不算。仅返回布尔值，不记录命中值。"""
    value = value.strip()
    if len(value) < 6:
        return False
    low = value.lower()
    if low in PLACEHOLDER_VALUES:
        return False
    if low.startswith(("your_", "your-", "example", "placeholder", "redacted", "changeme", "change_me")):
        return False
    if low.startswith(("<", "{{", "${", "$")):
        return False
    if any(ch in value for ch in "<>{}"):
        return False
    if value.endswith("..."):
        return False
    if not any(ch.isalnum() for ch in value):
        return False
    if all(ch in "*xX.#-_" for ch in value):
        return False
    # 能走到这里说明不是已知占位符，且长度 >= 6；纯字母词也按可疑值处理，
    # 宁可让人工看一眼，也不默认放行疑似口令/令牌。
    return True


def _value_after_assignment(rest: str) -> str | None:
    if not rest:
        return None
    first = rest[0]
    if first in "\"'“”‘’":
        pairs = {'"': '"', "'": "'", "“": "”", "‘": "’"}
        closer = pairs[first]
        end = rest.find(closer, 1, 400)
        if end != -1:
            return rest[1:end]
        return None
    m = re.match(r"[A-Za-z0-9][A-Za-z0-9._~+/=@!%^&*+-]{5,}", rest)
    if not m:
        return None
    return m.group(0).rstrip(".,;:!?)]}")


def _has_credential(text: str) -> bool:
    for pattern in CREDENTIAL_PATTERNS:
        if pattern.search(text):
            return True
    for m in CREDENTIAL_KEY_RE.finditer(text):
        value = _value_after_assignment(text[m.end() : m.end() + 420])
        if value is not None and _looks_like_secret_value(value):
            return True
    return False


def _has_internal_marker(text: str, masked: str) -> bool:
    # HTML 注释按原始文本检查，防止被转义后仍显示给读者
    if "<!--" in text or "-->" in text:
        return True
    if PROGRAM_RESIDUE_RE.search(masked) or PROGRAM_HEADING_RE.search(masked):
        return True
    if BRACKET_INTERNAL_RE.search(masked):
        return True
    if STRONG_INTERNAL_RE.search(masked):
        return True
    if PLACEHOLDER_MARKER_RE.search(masked):
        return True
    if RUN_METADATA_RE.search(masked):
        return True
    return False


def scan_credentials(text: str) -> list[str]:
    """只检查凭证格式，返回类别列表。"""
    if not isinstance(text, str) or not text:
        return []
    return ["credential"] if _has_credential(text) else []


def scan_text(text: str) -> list[str]:
    """检查公开文本中的敏感模式与未经审查的内部标记。

    返回类别列表（不含命中值）。邮箱/电话/私有路径/内部标记在遮盖普通
    http(s) URL 后的文本上检测；凭证格式在原始文本上检测。
    """
    if not isinstance(text, str) or not text:
        return []
    masked = _mask_urls(text)
    found: list[str] = []
    if _has_credential(text):
        found.append("credential")
    if EMAIL_RE.search(masked):
        found.append("email")
    if any(pattern.search(masked) for pattern in PHONE_PATTERNS):
        found.append("phone")
    if any(pattern.search(masked) for pattern in PRIVATE_PATH_PATTERNS):
        found.append("private-path")
    if _has_internal_marker(text, masked):
        found.append("internal-marker")
    return found


def _order_categories(categories) -> list[str]:
    cats = set(categories)
    return [c for c in CATEGORY_ORDER if c in cats] + sorted(cats - set(CATEGORY_ORDER))


# ---------------------------------------------------------------------------
# 内部程序附录剥离
# ---------------------------------------------------------------------------

_ATX_RE = re.compile(r"^ {0,3}(#{1,6})(?:[ \t]+(.*?))?[ \t]*$")
_FENCE_OPEN_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})[ \t]*(.*)$")


def _split_heading(line: str):
    m = _ATX_RE.match(line)
    if not m:
        return None
    level = len(m.group(1))
    title = m.group(2) or ""
    title = re.sub(r"[ \t]+#+[ \t]*$", "", title).strip()
    return level, title


def _plain_heading_title(title: str) -> str:
    title = re.sub(r"[`*_~]+", "", title)
    return re.sub(r"\s+", " ", title).strip()


def _is_internal_appendix_title(title: str) -> bool:
    t = _plain_heading_title(title)
    if re.match(r"^(?:来源表|状态块)\s*[（(][^）)\n]{0,160}程序", t):
        return True
    if t.startswith("程序核验短摘录"):
        return True
    return False


def _fence_open(line: str):
    m = _FENCE_OPEN_RE.match(line)
    if not m:
        return None
    marker = m.group(1)
    info = m.group(2) or ""
    if marker[0] == "`" and "`" in info:
        return None
    return marker[0], len(marker), info


def _fence_close(line: str, char: str, length: int) -> bool:
    m = re.match(r"^ {0,3}(" + re.escape(char) + r"{" + str(length) + r",})[ \t]*$", line)
    return bool(m)


def strip_internal_appendices(text: str) -> str:
    """只移除内部程序附录章节，保留其他公开内容。

    移除的标题（ATX 标题，忽略粗体/斜体等修饰）:
      - 来源表（程序按...）/ 来源表(程序...)
      - 状态块（程序按...）/ 状态块(程序...)
      - 程序核验短摘录（可带后缀，如“（程序按...）”）

    从该标题起，直到下一个同级或更高级标题之前都移除；更低级子标题一并移除。
    围栏代码块里的 # 行不会被误判为标题。普通“来源表”“公开来源”“证据边界”
    等章节不会被移除。
    """
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    out: list[str] = []
    fence = None  # (char, length)
    skip_level: int | None = None

    for line in lines:
        if fence is not None:
            if skip_level is None:
                out.append(line)
            if _fence_close(line, fence[0], fence[1]):
                fence = None
            continue

        opened = _fence_open(line)
        if opened is not None:
            fence = (opened[0], opened[1])
            if skip_level is None:
                out.append(line)
            continue

        heading = _split_heading(line)
        if skip_level is not None:
            if heading is not None and heading[0] <= skip_level:
                skip_level = None
                # 继续按普通行处理这个同级/更高级标题
            else:
                continue

        if heading is not None and _is_internal_appendix_title(heading[1]):
            skip_level = heading[0]
            continue

        out.append(line)

    # 清理因删除章节产生的首尾/连续空行，不改动正文文字
    cleaned: list[str] = []
    for line in out:
        if line.strip() == "" and (not cleaned or cleaned[-1].strip() == ""):
            continue
        cleaned.append(line)
    while cleaned and cleaned[-1].strip() == "":
        cleaned.pop()
    return "\n".join(cleaned)


# ---------------------------------------------------------------------------
# 安全 Markdown 渲染（转义原始 HTML，仅生成 http(s) 链接）
# ---------------------------------------------------------------------------

_HR_RE = re.compile(r"^ {0,3}(?:(?:\*[ \t]*){3,}|(?:-[ \t]*){3,}|(?:_[ \t]*){3,})$")
_LIST_ITEM_RE = re.compile(r"^([ \t]*)([-*+]|\d+[.)])[ \t]+(.*)$")
_TABLE_SEP_CELL_RE = re.compile(r"^:?-{3,}:?$")
_BARE_URL_RE = re.compile(
    r"""(?i)https?://[^\s<>"'，。；：！？、（）【】《》「」『』“”‘’)\]}]+"""
)
_AUTOLINK_RE = re.compile(r"^https?://[^\s<>]+$", re.IGNORECASE)


def _is_http_url(url: str) -> bool:
    if not isinstance(url, str):
        return False
    url = url.strip()
    if not url:
        return False
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url):
        return False
    if any(ch in url for ch in '"<>\\'):
        return False
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    return parsed.scheme.lower() in ("http", "https") and bool(parsed.netloc)


def _parse_md_link(text: str, start: int):
    """解析 [label](url) 或 [label](<url> "title")；返回 (label, url, end) 或 None。"""
    n = len(text)
    if start >= n or text[start] != "[":
        return None
    depth = 0
    j = start
    while j < n:
        ch = text[j]
        if ch == "\\" and j + 1 < n:
            j += 2
            continue
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                break
        j += 1
    if j >= n or text[j] != "]" or j + 1 >= n or text[j + 1] != "(":
        return None
    label = text[start + 1 : j]
    k = j + 2
    while k < n and text[k] in " \t":
        k += 1
    if k >= n:
        return None
    if text[k] == "<":
        close = text.find(">", k + 1)
        if close == -1:
            return None
        url = text[k + 1 : close]
        k = close + 1
    else:
        url_start = k
        paren = 1
        while k < n:
            ch = text[k]
            if ch == "\\" and k + 1 < n:
                k += 2
                continue
            if ch == "(":
                paren += 1
            elif ch == ")":
                paren -= 1
                if paren == 0:
                    break
            elif ch.isspace():
                break
            k += 1
        url = text[url_start:k]
    # 可选标题，然后必须是右括号
    m = re.match(r"""[ \t]+(?:"[^"]*"|'[^']*'|\([^)]*\))?[ \t]*\)""", text[k:])
    if m:
        end = k + m.end()
    elif k < n and text[k] == ")":
        end = k + 1
    else:
        return None
    return label, url.strip(), end


def render_inline(text: str) -> str:
    out: list[str] = []
    buf: list[str] = []
    i = 0
    n = len(text)

    def flush() -> None:
        if buf:
            out.append(html.escape("".join(buf), quote=True))
            buf.clear()

    while i < n:
        ch = text[i]

        # 行内代码
        if ch == "`":
            j = i
            while j < n and text[j] == "`":
                j += 1
            ticks = text[i:j]
            end = text.find(ticks, j)
            if end != -1:
                flush()
                out.append("<code>" + html.escape(text[j:end], quote=True) + "</code>")
                i = end + len(ticks)
                continue
            buf.append(ch)
            i += 1
            continue

        # Markdown 链接：仅 http(s) 生成 <a>，其他 scheme/相对地址保持字面文字
        if ch == "[":
            parsed = _parse_md_link(text, i)
            if parsed is not None:
                label, url, end = parsed
                if _is_http_url(url):
                    flush()
                    out.append(
                        '<a href="'
                        + html.escape(url, quote=True)
                        + '" rel="noopener noreferrer">'
                        + render_inline(label)
                        + "</a>"
                    )
                else:
                    buf.append(text[i:end])
                i = end
                continue

        # 自动链接 <https://...>
        if ch == "<":
            close = text.find(">", i + 1)
            if close != -1:
                raw = text[i + 1 : close].strip()
                if _AUTOLINK_RE.match(raw) and _is_http_url(raw):
                    flush()
                    out.append(
                        '<a href="'
                        + html.escape(raw, quote=True)
                        + '" rel="noopener noreferrer">'
                        + html.escape(raw, quote=True)
                        + "</a>"
                    )
                    i = close + 1
                    continue

        # 裸 http(s) URL
        lower8 = text[i : i + 8].lower()
        if lower8.startswith("http://") or lower8.startswith("https://"):
            prev = text[i - 1] if i > 0 else ""
            if not (prev.isalnum() or prev in "._-"):
                m = _BARE_URL_RE.match(text, i)
                if m:
                    url = m.group(0)
                    while url and url[-1] in ".,;:!?":
                        url = url[:-1]
                    if _is_http_url(url):
                        flush()
                        out.append(
                            '<a href="'
                            + html.escape(url, quote=True)
                            + '" rel="noopener noreferrer">'
                            + html.escape(url, quote=True)
                            + "</a>"
                        )
                        i += len(url)
                        continue

        # 粗体（仅 **...**；不处理原始 HTML）
        if text.startswith("**", i):
            end = text.find("**", i + 2)
            if end != -1 and end > i + 2:
                flush()
                out.append("<strong>" + render_inline(text[i + 2 : end]) + "</strong>")
                i = end + 2
                continue

        buf.append(ch)
        i += 1

    flush()
    return "".join(out)


def _split_table_row(line: str) -> list[str]:
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|") and not s.endswith("\\|"):
        s = s[:-1]
    cells: list[str] = []
    buf: list[str] = []
    in_code = False
    i = 0
    while i < len(s):
        ch = s[i]
        if ch == "\\" and i + 1 < len(s) and s[i + 1] == "|":
            buf.append("|")
            i += 2
            continue
        if ch == "`":
            in_code = not in_code
            buf.append(ch)
        elif ch == "|" and not in_code:
            cells.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
        i += 1
    cells.append("".join(buf).strip())
    return cells


def _is_table_start(lines: list[str], i: int) -> bool:
    if i + 1 >= len(lines) or "|" not in lines[i]:
        return False
    header = _split_table_row(lines[i])
    sep = _split_table_row(lines[i + 1])
    if not header or len(header) != len(sep):
        return False
    return all(_TABLE_SEP_CELL_RE.match(cell.strip()) for cell in sep)


def _render_table(lines: list[str], i: int):
    n = len(lines)
    headers = _split_table_row(lines[i])
    sep_cells = _split_table_row(lines[i + 1])
    aligns: list[str] = []
    for cell in sep_cells:
        c = cell.strip()
        if c.startswith(":") and c.endswith(":"):
            aligns.append("center")
        elif c.endswith(":"):
            aligns.append("right")
        else:
            aligns.append("left")
    i += 2
    rows: list[list[str]] = []
    while i < n:
        line = lines[i]
        if not line.strip() or "|" not in line:
            break
        if _fence_open(line) is not None or _split_heading(line) is not None:
            break
        if _LIST_ITEM_RE.match(line):
            break
        cells = _split_table_row(line)
        cells = (cells + [""] * len(headers))[: len(headers)]
        rows.append(cells)
        i += 1

    def cell_html(tag: str, text_cell: str, col: int, scope: bool = False) -> str:
        scope_attr = ' scope="col"' if scope else ""
        return (
            f'<{tag}{scope_attr} class="align-{aligns[col]}">'
            + render_inline(text_cell)
            + f"</{tag}>"
        )

    parts = ['<div class="table-wrap"><table><thead><tr>']
    for col, cell in enumerate(headers):
        parts.append(cell_html("th", cell, col, scope=True))
    parts.append("</tr></thead><tbody>")
    for row in rows:
        parts.append("<tr>")
        for col, cell in enumerate(row):
            parts.append(cell_html("td", cell, col))
        parts.append("</tr>")
    parts.append("</tbody></table></div>")
    return "".join(parts), i


def _render_list(lines: list[str], i: int):
    n = len(lines)
    items: list[tuple[int, bool, str]] = []
    j = i
    while j < n:
        m = _LIST_ITEM_RE.match(lines[j])
        if not m:
            break
        indent = len(m.group(1).expandtabs(4))
        ordered = m.group(2)[0].isdigit()
        items.append((indent, ordered, m.group(3).strip()))
        j += 1

    out: list[str] = []
    stack: list[dict] = []  # {indent, tag, li_open}
    for indent, ordered, text in items:
        tag = "ol" if ordered else "ul"
        while stack and indent < stack[-1]["indent"]:
            top = stack.pop()
            if top["li_open"]:
                out.append("</li>")
            out.append(f"</{top['tag']}>")
        if not stack:
            stack.append({"indent": indent, "tag": tag, "li_open": False})
            out.append(f"<{tag}>")
        elif indent > stack[-1]["indent"]:
            if not stack[-1]["li_open"]:
                out.append("<li>")
                stack[-1]["li_open"] = True
            stack.append({"indent": indent, "tag": tag, "li_open": False})
            out.append(f"<{tag}>")
        elif stack[-1]["tag"] != tag:
            top = stack.pop()
            if top["li_open"]:
                out.append("</li>")
            out.append(f"</{top['tag']}>")
            stack.append({"indent": indent, "tag": tag, "li_open": False})
            out.append(f"<{tag}>")
        top = stack[-1]
        if top["li_open"]:
            out.append("</li>")
        out.append("<li>" + render_inline(text))
        top["li_open"] = True

    while stack:
        top = stack.pop()
        if top["li_open"]:
            out.append("</li>")
        out.append(f"</{top['tag']}>")
    return "".join(out), j


def _starts_block(lines: list[str], i: int) -> bool:
    line = lines[i]
    if not line.strip():
        return True
    if _fence_open(line) is not None or _split_heading(line) is not None:
        return True
    if _HR_RE.match(line) or _LIST_ITEM_RE.match(line):
        return True
    if _is_table_start(lines, i):
        return True
    return False


def render_markdown(text: str) -> str:
    """安全渲染所需 Markdown 子集，所有原始 HTML 都经 html.escape 转义。"""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    out: list[str] = []
    i = 0
    n = len(lines)

    while i < n:
        line = lines[i]
        if not line.strip():
            i += 1
            continue

        opened = _fence_open(line)
        if opened is not None:
            char, length, info = opened
            code_lines: list[str] = []
            i += 1
            while i < n:
                if _fence_close(lines[i], char, length):
                    i += 1
                    break
                code_lines.append(lines[i])
                i += 1
            lang = re.sub(r"[^A-Za-z0-9_+-]", "", info.strip().split()[0] if info.strip() else "")[:30]
            class_attr = f' class="language-{lang}"' if lang else ""
            out.append(
                f"<pre><code{class_attr}>"
                + html.escape("\n".join(code_lines), quote=True)
                + "</code></pre>"
            )
            continue

        heading = _split_heading(line)
        if heading is not None:
            level, title = heading
            out.append(f"<h{level}>" + render_inline(title) + f"</h{level}>")
            i += 1
            continue

        if _HR_RE.match(line):
            out.append("<hr>")
            i += 1
            continue

        if _is_table_start(lines, i):
            table_html, i = _render_table(lines, i)
            out.append(table_html)
            continue

        if _LIST_ITEM_RE.match(line):
            list_html, i = _render_list(lines, i)
            out.append(list_html)
            continue

        para: list[str] = []
        while i < n and not _starts_block(lines, i):
            para.append(lines[i].strip())
            i += 1
        if para:
            out.append("<p>" + render_inline("\n".join(para)) + "</p>")

    return "\n".join(out)


# ---------------------------------------------------------------------------
# 数据模型与读取
# ---------------------------------------------------------------------------


@dataclass
class Leaf:
    qid: str
    title: str
    note: str = ""
    aliases: list[str] = field(default_factory=list)
    completed: bool = False


@dataclass
class Branch:
    title: str
    children: list["Branch | Leaf"] = field(default_factory=list)


@dataclass
class RunSelection:
    run_id: str
    qid: str
    sort_key: tuple
    artifacts_dir: Path

    def report_rel(self, filename: str) -> str:
        return f"runs/{_display_segment(self.run_id)}/artifacts/{filename}"


@dataclass
class SourceSection:
    mode: str  # table | legacy | invalid | empty | missing
    rows: list[tuple[str, str]] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    incomplete_count: int = 0


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except (OSError, ValueError):
        return False


def _display_segment(value: str) -> str:
    return re.sub(r"[\x00-\x1f\x7f]", "?", value)


def _is_safe_qid(qid: str) -> bool:
    if not isinstance(qid, str) or not qid or qid in (".", ".."):
        return False
    if len(qid.encode("utf-8", "ignore")) > 200:
        return False
    for ch in qid:
        if ch in "/\\?#%" or ch.isspace() or ord(ch) < 32 or ord(ch) == 127:
            return False
    return True


def _parse_created_at(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        try:
            number = float(value)
        except (OverflowError, ValueError):
            return None
        return number if math.isfinite(number) else None
    if not isinstance(value, str):
        return None
    s = value.strip()
    if not s:
        return None
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    s = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s)
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    try:
        return dt.timestamp()
    except (OverflowError, OSError, ValueError):
        return None


def _load_questions(source: Path, source_resolved: Path):
    path = source / "data" / "questions.json"
    if path.is_symlink() or not path.is_file() or not _is_within(path, source_resolved):
        raise ExportError("缺少或无法读取 data/questions.json")
    try:
        raw = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError):
        raise ExportError("无法读取 data/questions.json（读取或编码错误）")
    try:
        data = json.loads(raw)
    except ValueError:
        raise ExportError("无法解析 data/questions.json（JSON 格式错误）")
    if not isinstance(data, dict) or not isinstance(data.get("tree"), list):
        raise ExportError("data/questions.json 缺少 tree 数组")

    seen_ids: set[str] = set()

    def parse_node(node):
        if not isinstance(node, dict):
            return None
        node_type = node.get("type")
        if node_type == "leaf":
            qid = node.get("id")
            if not isinstance(qid, str) or not _is_safe_qid(qid) or qid in seen_ids:
                return None
            title = node.get("title")
            if not isinstance(title, str) or not title.strip():
                return None
            note = node.get("note")
            note = note.strip() if isinstance(note, str) else ""
            aliases_raw = node.get("aliases")
            aliases: list[str] = []
            if isinstance(aliases_raw, list):
                for alias in aliases_raw:
                    if isinstance(alias, str) and alias.strip():
                        aliases.append(alias.strip())
            seen_ids.add(qid)
            return Leaf(qid=qid, title=title.strip(), note=note, aliases=aliases)

        if node_type == "branch" or isinstance(node.get("children"), list):
            title = node.get("title")
            if not isinstance(title, str) or not title.strip():
                title = "未命名分类"
            children = []
            raw_children = node.get("children")
            if isinstance(raw_children, list):
                for child in raw_children:
                    parsed = parse_node(child)
                    if parsed is not None:
                        children.append(parsed)
            return Branch(title=title.strip(), children=children)
        return None

    tree = []
    for node in data["tree"]:
        parsed = parse_node(node)
        if parsed is not None:
            tree.append(parsed)
    return tree


def _iter_leaves(nodes) -> list[Leaf]:
    result: list[Leaf] = []
    for node in nodes:
        if isinstance(node, Leaf):
            result.append(node)
        else:
            result.extend(_iter_leaves(node.children))
    return result


def _branch_stats(branch: Branch) -> tuple[int, int]:
    leaves = _iter_leaves(branch.children)
    return len(leaves), sum(1 for leaf in leaves if leaf.completed)


def _metadata_texts(tree) -> list[str]:
    texts: list[str] = []

    def walk(nodes) -> None:
        for node in nodes:
            if isinstance(node, Leaf):
                texts.extend([node.title, node.note, *node.aliases])
            else:
                texts.append(node.title)
                walk(node.children)

    walk(tree)
    return [t for t in texts if isinstance(t, str) and t]


def _select_runs(source: Path, source_resolved: Path, valid_qids: set[str]) -> dict[str, RunSelection]:
    runs_dir = source / "runs"
    if runs_dir.is_symlink() or not runs_dir.is_dir() or not _is_within(runs_dir, source_resolved):
        return {}
    try:
        entries = sorted(os.scandir(runs_dir), key=lambda e: e.name)
    except OSError:
        return {}

    best: dict[str, RunSelection] = {}
    for entry in entries:
        try:
            if not entry.is_dir(follow_symlinks=False):
                continue
        except OSError:
            continue
        run_id = entry.name
        run_path = runs_dir / run_id
        state_path = run_path / "state.json"
        if state_path.is_symlink() or not state_path.is_file() or not _is_within(state_path, source_resolved):
            continue
        try:
            state = json.loads(state_path.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeError, ValueError):
            continue
        if not isinstance(state, dict):
            continue
        qid = state.get("question_id")
        if not isinstance(qid, str) or qid not in valid_qids:
            continue
        if state.get("dry") is not False:
            continue
        steps = state.get("steps")
        if not isinstance(steps, dict):
            continue
        step06 = steps.get("06")
        if not isinstance(step06, dict) or step06.get("status") != "done":
            continue
        created_ts = _parse_created_at(state.get("created_at"))
        if created_ts is None:
            continue
        artifacts = run_path / "artifacts"
        if artifacts.is_symlink() or not artifacts.is_dir() or not _is_within(artifacts, source_resolved):
            continue
        complete = True
        for name in MD_FILES:
            md_path = artifacts / name
            if md_path.is_symlink() or not md_path.is_file() or not _is_within(md_path, source_resolved):
                complete = False
                break
        if not complete:
            continue
        key = (created_ts, run_id)
        current = best.get(qid)
        if current is None or key > current.sort_key:
            best[qid] = RunSelection(run_id=run_id, qid=qid, sort_key=key, artifacts_dir=artifacts)
    return best


def _parse_sources(raw: str) -> SourceSection:
    try:
        data = json.loads(raw)
    except ValueError:
        return SourceSection(mode="invalid")

    def extract_row(item):
        if not isinstance(item, dict):
            return None, True
        id_value = item.get("id", item.get("source_id"))
        url_value = item.get("url")
        if isinstance(id_value, bool) or not isinstance(id_value, (str, int)):
            return None, True
        id_text = str(id_value).strip()
        if not id_text:
            return None, True
        if not isinstance(url_value, str):
            return None, True
        url_text = url_value.strip()
        if not _is_http_url(url_text):
            return None, True
        return (id_text, url_text), False

    def parse_rows(items, mapping=False):
        rows: list[tuple[str, str]] = []
        bad = 0
        if mapping:
            for key, value in items.items():
                id_text = str(key).strip() if isinstance(key, str) else ""
                if isinstance(value, str):
                    url_text = value.strip()
                elif isinstance(value, dict) and isinstance(value.get("url"), str):
                    url_text = value["url"].strip()
                else:
                    url_text = ""
                if id_text and _is_http_url(url_text):
                    rows.append((id_text, url_text))
                else:
                    bad += 1
            return SourceSection(mode="table", rows=rows, incomplete_count=bad)
        for item in items:
            row, is_bad = extract_row(item)
            if row is not None:
                rows.append(row)
            if is_bad:
                bad += 1
        return SourceSection(mode="table", rows=rows, incomplete_count=bad)

    if isinstance(data, list):
        return parse_rows(data)

    if isinstance(data, dict):
        if isinstance(data.get("sources"), list):
            return parse_rows(data["sources"])
        if isinstance(data.get("sources"), dict):
            return parse_rows(data["sources"], mapping=True)

        if isinstance(data.get("urls"), list):
            urls_items = data["urls"]
            # 旧格式：urls 为字符串数组 -> 不猜 ID 映射
            if all(isinstance(item, str) for item in urls_items):
                valid_urls = [item.strip() for item in urls_items if _is_http_url(item.strip())]
                bad = len(urls_items) - len(valid_urls)
                return SourceSection(mode="legacy", urls=valid_urls, incomplete_count=bad)
            # 若数组元素是带明确 id 与 url 的对象，则按明确列展示；字符串只作为旧式未编号链接
            rows: list[tuple[str, str]] = []
            urls: list[str] = []
            bad = 0
            for item in urls_items:
                if isinstance(item, str):
                    if _is_http_url(item.strip()):
                        urls.append(item.strip())
                    else:
                        bad += 1
                else:
                    row, is_bad = extract_row(item)
                    if row is not None:
                        rows.append(row)
                    if is_bad:
                        bad += 1
            if rows:
                section = SourceSection(mode="table", rows=rows, incomplete_count=bad)
                # 如同时存在旧式未编号 URL，在 table 旁不猜测 ID；只在没有 rows 时降级为 legacy
                if urls:
                    section = SourceSection(mode="legacy", urls=urls, incomplete_count=bad + len(rows))
                return section
            return SourceSection(mode="legacy", urls=urls, incomplete_count=bad)

        # 明确的 { "<id>": "<url>" } 或 { "<id>": {"url": "..."} } 映射
        if data and not any(k in data for k in ("sources", "urls")):
            values = list(data.values())
            if all(
                (isinstance(v, str) and _is_http_url(v.strip()))
                or (isinstance(v, dict) and isinstance(v.get("url"), str))
                for v in values
            ):
                return parse_rows(data, mapping=True)

    return SourceSection(mode="empty")


def _render_sources(section: SourceSection) -> str:
    parts = [
        '<section class="sources" aria-labelledby="sources-title">',
        '<h2 id="sources-title">公开来源</h2>',
    ]

    def link(url: str) -> str:
        return (
            '<a href="' + html.escape(url, quote=True) + '" rel="noopener noreferrer">'
            + html.escape(url, quote=True)
            + "</a>"
        )

    if section.mode == "table" and section.rows:
        if section.incomplete_count:
            parts.append(
                '<p class="notice warn">来源材料不完整：有 '
                + str(section.incomplete_count)
                + " 条缺少明确 ID 或有效的 http(s) URL，未予展示。</p>"
            )
        parts.append('<div class="table-wrap"><table class="source-table"><thead><tr>')
        parts.append('<th scope="col">来源 ID</th><th scope="col">URL</th></tr></thead><tbody>')
        for source_id, url in section.rows:
            parts.append(
                "<tr><td class=\"source-id\">"
                + html.escape(source_id, quote=True)
                + "</td><td>"
                + link(url)
                + "</td></tr>"
            )
        parts.append("</tbody></table></div>")
        parts.append(
            '<p class="source-note">以上来源 ID 与 URL 按原材料列示，未作独立核实；'
            "列出链接不代表结论已获专业审核。</p>"
        )
    elif section.mode == "legacy":
        parts.append(
            '<p class="notice warn">来源材料不完整：仅有 URL 列表，缺少明确来源 ID，'
            "未建立 ID 映射；以下仅按原样列出 URL，未作独立核实。</p>"
        )
        if section.urls:
            parts.append('<ul class="source-urls">')
            for url in section.urls:
                parts.append("<li>" + link(url) + "</li>")
            parts.append("</ul>")
        else:
            parts.append('<p class="muted">原材料中没有可展示的 http(s) URL。</p>')
        if section.incomplete_count:
            parts.append(
                '<p class="source-note">另有 '
                + str(section.incomplete_count)
                + " 条 URL 不是有效的 http(s) 地址，未予展示。</p>"
            )
    elif section.mode == "missing":
        parts.append(
            '<p class="notice">来源材料未提供或无法读取，未展示来源清单；未作独立核实。'
            "正文中的证据边界与提示仍然适用。</p>"
        )
    elif section.mode == "invalid":
        parts.append(
            '<p class="notice warn">来源材料格式无法解析，未展示来源清单；未作独立核实。</p>'
        )
    else:
        parts.append(
            '<p class="notice warn">来源材料不完整：未提供明确的来源 ID 与 http(s) URL，'
            "未展示来源清单，未作独立核实。</p>"
        )

    parts.append("</section>")
    return "\n".join(parts)


# ---------------------------------------------------------------------------
# HTML 模板（无外部脚本/CSS/字体/图片）
# ---------------------------------------------------------------------------

BASE_CSS = """
:root {
  --bg: #f5f2ea;
  --paper: #fffdf8;
  --ink: #211c16;
  --muted: #6d655a;
  --line: #e5dccd;
  --accent: #b8441c;
  --accent-dark: #8e3112;
  --accent-soft: #fbe8dc;
  --teal: #1d665d;
  --teal-soft: #e3f1ec;
  --amber: #855810;
  --amber-soft: #fbf0d6;
  --danger-soft: #fde8e4;
  --shadow: 0 16px 44px rgba(65, 45, 22, .08);
  --radius: 16px;
}
* { box-sizing: border-box; }
[hidden] { display: none !important; }
html { scroll-behavior: smooth; }
body {
  margin: 0;
  background:
    radial-gradient(circle at 8% -8%, #fde4d2 0, transparent 34rem),
    radial-gradient(circle at 100% 0, #e2f0e9 0, transparent 30rem),
    var(--bg);
  color: var(--ink);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", "Noto Sans CJK SC", sans-serif;
  line-height: 1.75;
  -webkit-font-smoothing: antialiased;
  text-rendering: optimizeLegibility;
}
a { color: var(--accent); text-underline-offset: .18em; text-decoration-thickness: .08em; }
a:hover { color: var(--accent-dark); }
a:focus-visible, button:focus-visible, input:focus-visible, summary:focus-visible {
  outline: 3px solid rgba(184, 68, 28, .35);
  outline-offset: 2px;
  border-radius: 6px;
}
.shell { width: min(980px, calc(100% - 32px)); margin: 0 auto; }
.site-header {
  display: flex; align-items: center; justify-content: space-between; gap: 16px;
  padding: 26px 0 12px;
}
.brand { display: inline-flex; align-items: center; gap: 10px; color: var(--ink); text-decoration: none; font-weight: 800; }
.brand:hover { color: var(--ink); }
.brand-mark {
  width: 36px; height: 36px; display: grid; place-items: center; border-radius: 11px;
  background: var(--ink); color: #fff7ec; font-size: 18px; line-height: 1;
  box-shadow: 4px 4px 0 rgba(184, 68, 28, .22);
}
.brand-name { font-size: 1.22rem; letter-spacing: .02em; }
.header-note { color: var(--muted); font-size: .8rem; letter-spacing: .1em; }
.hero {
  background: var(--paper); border: 1px solid var(--line); border-radius: 24px;
  padding: clamp(24px, 5vw, 48px); box-shadow: var(--shadow); margin-top: 10px;
}
.kicker { margin: 0 0 10px; color: var(--accent); font-size: .82rem; font-weight: 700; letter-spacing: .14em; }
.hero h1 { margin: 0; font-size: clamp(1.9rem, 5vw, 3.15rem); line-height: 1.22; letter-spacing: -.02em; }
.lede { margin: 14px 0 0; max-width: 44rem; color: #4d453c; font-size: clamp(1rem, 2vw, 1.08rem); }
.disclaimer {
  margin: 20px 0 0; padding: 13px 16px; border-radius: 12px;
  background: var(--amber-soft); border: 1px solid #f0dfb9; color: #5f430e;
  font-size: .9rem; line-height: 1.7;
}
.disclaimer.compact { margin-top: 14px; font-size: .86rem; }
.disclaimer strong { color: #4d3508; }
.stats {
  display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px;
  margin-top: 24px;
}
.stat {
  display: flex; flex-direction: column; gap: 2px; padding: 14px 16px;
  border: 1px solid var(--line); border-radius: 14px; background: #fbf8f2;
}
.stat-value { font-size: 1.65rem; line-height: 1.2; font-weight: 800; letter-spacing: -.02em; }
.stat-label { color: var(--muted); font-size: .82rem; }
.stat-done .stat-value { color: var(--teal); }
.stat-pending .stat-value { color: var(--amber); }
.toolbar {
  display: flex; flex-wrap: wrap; align-items: center; gap: 12px;
  margin: 28px 0 8px;
}
.search-wrap { flex: 1 1 280px; position: relative; }
.search-wrap::before {
  content: "⌕"; position: absolute; left: 15px; top: 50%; transform: translateY(-52%);
  color: var(--muted); font-size: 1.25rem; pointer-events: none;
}
#search {
  width: 100%; padding: 13px 16px 13px 42px; border-radius: 999px;
  border: 1px solid #d9cdbb; background: var(--paper); color: var(--ink);
  font: inherit; font-size: 1rem; box-shadow: 0 6px 18px rgba(65, 45, 22, .05);
}
#search::placeholder { color: #948a7d; }
.toolbar-actions { display: flex; gap: 8px; }
.toolbar button {
  border: 1px solid #d9cdbb; background: rgba(255, 253, 248, .7); color: #554b40;
  padding: 9px 13px; border-radius: 999px; font: inherit; font-size: .84rem; cursor: pointer;
}
.toolbar button:hover { border-color: var(--accent); color: var(--accent-dark); }
.result-count { margin: 0 0 14px; color: var(--muted); font-size: .88rem; }
.tree { display: flex; flex-direction: column; gap: 14px; }
.category {
  background: var(--paper); border: 1px solid var(--line); border-radius: var(--radius);
  box-shadow: 0 8px 26px rgba(65, 45, 22, .045); overflow: hidden;
}
.category > summary {
  list-style: none; cursor: pointer; display: flex; align-items: center; justify-content: space-between;
  gap: 14px; padding: 16px 20px; font-weight: 700; user-select: none;
}
.category > summary::-webkit-details-marker { display: none; }
.category > summary::before {
  content: "＋"; display: inline-grid; place-items: center; flex: 0 0 auto;
  width: 24px; height: 24px; margin-right: 2px; border-radius: 8px;
  background: var(--accent-soft); color: var(--accent-dark); font-size: .9rem; line-height: 1;
}
.category[open] > summary::before { content: "－"; }
.category > summary:hover { background: #fdf9f2; }
.cat-name { flex: 1 1 auto; font-size: 1.06rem; }
.cat-meta { flex: 0 0 auto; color: var(--muted); font-size: .8rem; font-weight: 500; white-space: nowrap; }
.cat-body { border-top: 1px solid var(--line); padding: 4px 20px 14px; }
.category-sub { margin: 12px 0 4px; box-shadow: none; background: #fcf9f3; }
.category-sub > summary { padding: 11px 14px; font-size: .95rem; }
.category-sub .cat-body { padding: 2px 12px 8px; }
.leaves { list-style: none; margin: 0; padding: 0; }
.leaf { padding: 14px 2px; border-bottom: 1px dashed #e7decf; }
.leaf:last-child { border-bottom: none; }
.leaf-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; }
.leaf-title { font-weight: 700; font-size: 1.02rem; line-height: 1.55; text-decoration: none; }
a.leaf-title:hover { text-decoration: underline; }
.leaf-title.is-pending { color: #5b5349; }
.leaf-note { margin: 5px 0 0; color: #5f574d; font-size: .9rem; }
.leaf-aliases { margin: 4px 0 0; color: #8a7f71; font-size: .8rem; }
.tag {
  display: inline-flex; align-items: center; flex: 0 0 auto;
  padding: 2px 10px; border-radius: 999px; font-size: .76rem; font-weight: 700; line-height: 1.7;
  white-space: nowrap;
}
.tag-done { background: var(--teal-soft); color: #165249; border: 1px solid #c5e2d8; }
.tag-pending { background: var(--amber-soft); color: #70490a; border: 1px solid #eed9ad; }
.empty {
  margin: 8px 0 0; padding: 30px 20px; text-align: center; color: var(--muted);
  background: var(--paper); border: 1px dashed #d7cbb9; border-radius: var(--radius);
}
.site-footer { margin: 34px 0 0; padding: 22px 0 38px; border-top: 1px solid rgba(166, 146, 119, .28); color: var(--muted); font-size: .84rem; }
.site-footer p { margin: 5px 0; }
.site-footer strong { color: #4d4439; }
.back-link { margin: 6px 0 18px; font-size: .9rem; }
.back-link a { text-decoration: none; font-weight: 600; }
.back-link.bottom { margin: 28px 0 0; }
.page-head {
  background: var(--paper); border: 1px solid var(--line); border-radius: 22px;
  padding: clamp(22px, 4vw, 36px); box-shadow: var(--shadow);
}
.eyebrow { margin: 0 0 8px; color: var(--accent); font-size: .8rem; font-weight: 700; letter-spacing: .1em; }
.page-title-row { display: flex; flex-wrap: wrap; align-items: center; gap: 12px; }
.page-head h1 { margin: 0; font-size: clamp(1.65rem, 4vw, 2.5rem); line-height: 1.28; letter-spacing: -.015em; }
.page-head .lead-note { margin: 12px 0 0; color: #5f574d; }
.steps {
  display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 8px;
  margin: 18px 0 20px;
}
.step-link {
  display: flex; flex-direction: column; gap: 2px; padding: 10px 12px;
  border: 1px solid var(--line); border-radius: 12px; background: rgba(255, 253, 248, .78);
  color: #51483d; text-decoration: none; line-height: 1.4; min-width: 0;
}
.step-link:hover { border-color: #d6b39e; color: var(--accent-dark); background: #fffaf3; }
.step-link.is-active { background: var(--ink); border-color: var(--ink); color: #fff8ee; }
.step-no { font-size: .72rem; font-weight: 700; letter-spacing: .08em; opacity: .7; }
.step-label { font-size: .86rem; font-weight: 700; overflow-wrap: anywhere; }
.guide-body, .markdown {
  background: var(--paper); border: 1px solid var(--line); border-radius: 22px;
  padding: clamp(22px, 4.2vw, 44px); box-shadow: 0 10px 30px rgba(65, 45, 22, .05);
}
.markdown { margin-top: 0; overflow-wrap: anywhere; }
.markdown > :first-child { margin-top: 0; }
.markdown > :last-child { margin-bottom: 0; }
.markdown h1, .markdown h2, .markdown h3, .markdown h4, .markdown h5, .markdown h6 {
  line-height: 1.35; letter-spacing: -.01em; color: #1d1813; margin: 1.55em 0 .55em;
}
.markdown h1 { font-size: 1.85rem; padding-bottom: .35em; border-bottom: 2px solid var(--accent-soft); }
.markdown h2 { font-size: 1.42rem; padding-bottom: .25em; border-bottom: 1px solid var(--line); }
.markdown h3 { font-size: 1.16rem; color: #463c31; }
.markdown h4, .markdown h5, .markdown h6 { font-size: 1rem; color: #51463a; }
.markdown p { margin: .85em 0; }
.markdown ul, .markdown ol { margin: .8em 0; padding-left: 1.5em; }
.markdown li { margin: .28em 0; }
.markdown li > ul, .markdown li > ol { margin: .25em 0; }
.markdown strong { font-weight: 750; color: #1a1510; }
.markdown code {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
  font-size: .88em; background: #f4eee4; border: 1px solid #eadfce; border-radius: 6px;
  padding: .1em .36em; overflow-wrap: anywhere;
}
.markdown pre {
  margin: 1em 0; padding: 16px 18px; border-radius: 12px; background: #201b16; color: #f8f1e6;
  overflow-x: auto; line-height: 1.65; border: 1px solid #352d25;
}
.markdown pre code { background: transparent; border: none; padding: 0; color: inherit; font-size: .86rem; white-space: pre; overflow-wrap: normal; }
.markdown hr { border: none; border-top: 1px dashed #d8cbb8; margin: 1.6em 0; }
.markdown a { overflow-wrap: anywhere; }
.table-wrap { width: 100%; overflow-x: auto; margin: 1em 0; border: 1px solid var(--line); border-radius: 12px; }
.markdown table, .source-table { width: 100%; border-collapse: collapse; font-size: .92rem; background: #fffdf9; }
.markdown th, .markdown td, .source-table th, .source-table td {
  padding: 10px 13px; border-bottom: 1px solid #eee5d8; text-align: left; vertical-align: top;
}
.markdown thead th, .source-table thead th { background: #f8f2e8; color: #4b4136; font-weight: 700; white-space: nowrap; }
.markdown tbody tr:last-child td, .source-table tbody tr:last-child td { border-bottom: none; }
.markdown .align-center { text-align: center; }
.markdown .align-right { text-align: right; }
.markdown .align-left { text-align: left; }
.sources {
  margin-top: 20px; background: var(--paper); border: 1px solid var(--line); border-radius: 22px;
  padding: clamp(20px, 4vw, 32px); box-shadow: 0 10px 30px rgba(65, 45, 22, .04);
}
.sources h2 { margin: 0 0 12px; font-size: 1.3rem; }
.source-id { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: .86rem; white-space: nowrap; font-weight: 700; }
.source-table td a, .source-urls a { overflow-wrap: anywhere; }
.source-urls { margin: 10px 0 0; padding-left: 1.25em; }
.source-urls li { margin: 5px 0; }
.source-note { margin: 12px 0 0; color: var(--muted); font-size: .82rem; }
.notice { margin: 0 0 12px; padding: 11px 14px; border-radius: 10px; background: #f7f2e9; border: 1px solid var(--line); color: #55493a; font-size: .88rem; }
.notice.warn { background: var(--amber-soft); border-color: #eed9ad; color: #65460c; }
.muted { color: var(--muted); font-size: .88rem; }
@media (max-width: 760px) {
  .header-note { display: none; }
  .stats { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .steps { grid-template-columns: repeat(3, minmax(0, 1fr)); }
  .category > summary { padding: 14px 15px; }
  .cat-body { padding: 2px 15px 10px; }
}
@media (max-width: 460px) {
  .shell { width: min(100% - 22px, 980px); }
  .hero { border-radius: 18px; }
  .steps { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .leaf-head { flex-direction: column; gap: 6px; }
}
@media (prefers-reduced-motion: reduce) {
  html { scroll-behavior: auto; }
}
""".strip()

SEARCH_SCRIPT = """
(function () {
  var input = document.getElementById('search');
  if (!input) return;
  var items = Array.prototype.slice.call(document.querySelectorAll('li.leaf'));
  var cats = Array.prototype.slice.call(document.querySelectorAll('details.category'));
  var count = document.getElementById('result-count');
  var empty = document.getElementById('no-results');
  function norm(value) { return (value || '').toLowerCase().trim(); }
  function apply() {
    var q = norm(input.value);
    var shown = 0;
    items.forEach(function (item) {
      var hay = norm(item.getAttribute('data-search'));
      var hit = !q || hay.indexOf(q) !== -1;
      item.hidden = !hit;
      if (hit) shown += 1;
    });
    cats.slice().reverse().forEach(function (cat) {
      var any = Array.prototype.some.call(cat.querySelectorAll('li.leaf'), function (item) {
        return !item.hidden;
      });
      cat.hidden = !any;
      if (q && any) cat.open = true;
    });
    if (count) {
      count.textContent = q ? ('显示 ' + shown + ' / ' + items.length + ' 题') : ('共 ' + items.length + ' 题');
    }
    if (empty) empty.hidden = shown !== 0;
  }
  input.addEventListener('input', apply);
  Array.prototype.forEach.call(document.querySelectorAll('[data-toggle]'), function (btn) {
    btn.addEventListener('click', function () {
      var open = btn.getAttribute('data-toggle') === 'open';
      cats.forEach(function (cat) { cat.open = open; });
    });
  });
})();
""".strip()


def _document(title: str, body: str, script: str = "") -> str:
    script_html = f"\n<script>\n{script}\n</script>" if script else ""
    return (
        "<!DOCTYPE html>\n"
        '<html lang="zh-CN">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        "style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; "
        "base-uri 'none'; form-action 'none'\">\n"
        '<meta name="description" content="牛逼How：AI 辅助整理的方法指南，仅作方法参考。">\n'
        f"<title>{html.escape(title, quote=True)}</title>\n"
        f"<style>\n{BASE_CSS}\n</style>\n"
        "</head>\n"
        "<body>\n"
        f"{body}"
        f"{script_html}\n"
        "</body>\n"
        "</html>\n"
    )


def _header(home_href: str) -> str:
    return (
        '<header class="site-header">\n'
        f'  <a class="brand" href="{html.escape(home_href, quote=True)}">'
        '<span class="brand-mark" aria-hidden="true">牛</span>'
        f'<span class="brand-name">{SITE_NAME}</span></a>\n'
        '  <span class="header-note">方法指南 · 静态站</span>\n'
        "</header>"
    )


SITE_DISCLAIMER = (
    "本站内容由 AI 辅助整理，仅作方法参考，不构成专业审核或专业结论；"
    "请以各指南正文中的证据边界与提示为准，来源链接不代表经过独立核实。"
)


def _footer(home_href: str | None = None) -> str:
    nav = ""
    if home_href:
        nav = f'\n  <p class="footer-nav"><a href="{html.escape(home_href, quote=True)}">← 返回全部题目</a></p>'
    return (
        '<footer class="site-footer">\n'
        f"  <p><strong>{SITE_NAME}</strong> · 内容由 AI 辅助整理，仅作方法参考，不构成专业审核或专业结论。</p>\n"
        "  <p>来源与证据边界请以正文为准；列出链接不代表经过独立核实。</p>"
        f"{nav}\n"
        "</footer>"
    )


def _render_leaf(leaf: Leaf, category_names: list[str]) -> str:
    if leaf.completed:
        href = f"q/{quote(leaf.qid, safe='-._~')}/index.html"
        title_html = (
            f'<a class="leaf-title" href="{html.escape(href, quote=True)}">'
            f"{html.escape(leaf.title, quote=True)}</a>"
        )
        tag = '<span class="tag tag-done">成稿</span>'
    else:
        title_html = f'<span class="leaf-title is-pending">{html.escape(leaf.title, quote=True)}</span>'
        tag = '<span class="tag tag-pending">待补</span>'

    search_blob = " ".join([*category_names, leaf.title, leaf.note, *leaf.aliases, leaf.qid]).lower()
    extras = []
    if leaf.note:
        extras.append(f'<p class="leaf-note">{html.escape(leaf.note, quote=True)}</p>')
    if leaf.aliases:
        extras.append(
            f'<p class="leaf-aliases">别名：{html.escape("、".join(leaf.aliases), quote=True)}</p>'
        )
    return (
        f'<li class="leaf" data-search="{html.escape(search_blob, quote=True)}">\n'
        f'  <div class="leaf-head">{title_html}{tag}</div>\n'
        + ("\n".join("  " + item for item in extras) + "\n" if extras else "")
        + "</li>"
    )


def _render_branch(branch: Branch, ancestors: list[str], is_top: bool) -> str:
    names = [*ancestors, branch.title]
    total, done = _branch_stats(branch)
    parts = []
    leaf_children = [c for c in branch.children if isinstance(c, Leaf)]
    branch_children = [c for c in branch.children if isinstance(c, Branch)]
    if leaf_children:
        parts.append('<ul class="leaves">')
        for leaf in leaf_children:
            parts.append(_render_leaf(leaf, names))
        parts.append("</ul>")
    for sub in branch_children:
        if _iter_leaves(sub.children):
            parts.append(_render_branch(sub, names, False))
    cls = "category" if is_top else "category category-sub"
    return (
        f'<details class="{cls}" open>\n'
        f'  <summary><span class="cat-name">{html.escape(branch.title, quote=True)}</span>'
        f'<span class="cat-meta">{total} 题 · 成稿 {done}</span></summary>\n'
        f'  <div class="cat-body">\n' + "\n".join(parts) + "\n  </div>\n"
        "</details>"
    )


def _site_stats(tree) -> dict:
    leaves = _iter_leaves(tree)
    total = len(leaves)
    completed = sum(1 for leaf in leaves if leaf.completed)
    top_categories = [node for node in tree if isinstance(node, Branch) and _iter_leaves(node.children)]
    return {
        "total": total,
        "completed": completed,
        "pending": total - completed,
        "categories": len(top_categories),
    }


def render_index(tree) -> str:
    leaves = _iter_leaves(tree)
    stats = _site_stats(tree)
    header = _header("index.html")

    sections = []
    root_leaves = [node for node in tree if isinstance(node, Leaf)]
    if root_leaves:
        sections.append(
            '<div class="category"><div class="cat-body"><ul class="leaves">'
            + "".join(_render_leaf(leaf, []) for leaf in root_leaves)
            + "</ul></div></div>"
        )
    for node in tree:
        if isinstance(node, Branch) and _iter_leaves(node.children):
            sections.append(_render_branch(node, [], True))
    if not sections:
        sections.append('<p class="empty">暂无可用题目。</p>')

    toolbar = (
        '<div class="toolbar">\n'
        '  <label class="sr-only" for="search" style="position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0;">搜索题目</label>\n'
        '  <div class="search-wrap"><input id="search" type="search" placeholder="搜索题目、简介或别名…" autocomplete="off"></div>\n'
        '  <div class="toolbar-actions">\n'
        '    <button type="button" data-toggle="open">展开全部</button>\n'
        '    <button type="button" data-toggle="close">收起全部</button>\n'
        "  </div>\n"
        "</div>\n"
        f'<p class="result-count" id="result-count" aria-live="polite">共 {stats["total"]} 题</p>'
    )

    body = (
        '<div class="shell">\n'
        f"{header}\n"
        "<main>\n"
        '<section class="hero">\n'
        '  <p class="kicker">AI 辅助整理 · 仅作方法参考</p>\n'
        "  <h1>把一件事，做成有章法的好方法。</h1>\n"
        '  <p class="lede">按分类浏览题目：成稿可进入六步指南，待补仅展示状态，未完成内容不会导出。</p>\n'
        f'  <p class="disclaimer"><strong>说明：</strong>{html.escape(SITE_DISCLAIMER, quote=True)}</p>\n'
        '  <div class="stats" aria-label="站点统计">\n'
        f'    <div class="stat"><span class="stat-value" data-stat="total">{stats["total"]}</span><span class="stat-label">全部题目</span></div>\n'
        f'    <div class="stat stat-done"><span class="stat-value" data-stat="completed">{stats["completed"]}</span><span class="stat-label">成稿</span></div>\n'
        f'    <div class="stat stat-pending"><span class="stat-value" data-stat="pending">{stats["pending"]}</span><span class="stat-label">待补</span></div>\n'
        f'    <div class="stat"><span class="stat-value" data-stat="categories">{stats["categories"]}</span><span class="stat-label">分类</span></div>\n'
        "  </div>\n"
        "</section>\n"
        f"{toolbar}\n"
        '<div class="tree" id="tree">\n'
        + "\n".join(sections)
        + "\n</div>\n"
        '<p id="no-results" class="empty" hidden>没有匹配的题目，换个关键词试试。</p>\n'
        "</main>\n"
        f"{_footer()}\n"
        "</div>"
    )
    return _document(f"{SITE_NAME} · 方法指南", body, SEARCH_SCRIPT)


def _steps_nav(active_no: str, is_index: bool) -> str:
    parts = ['<nav class="steps" aria-label="六步成稿">']
    for no, md_name, label in STEP_DEFS:
        if no == "06":
            href = "#step-06" if is_index else "index.html#step-06"
        else:
            href = md_name[:-3] + ".html"
        active = no == active_no
        cls = "step-link is-active" if active else "step-link"
        current = ' aria-current="page"' if active else ""
        parts.append(
            f'<a class="{cls}" href="{html.escape(href, quote=True)}"{current}>'
            f'<span class="step-no">{no}</span>'
            f'<span class="step-label">{html.escape(label, quote=True)}</span></a>'
        )
    parts.append("</nav>")
    return "".join(parts)


def render_guide_page(leaf: Leaf, docs: dict[str, str], sources: SourceSection) -> str:
    header = _header("../../index.html")
    note_html = (
        f'<p class="lead-note">{html.escape(leaf.note, quote=True)}</p>' if leaf.note else ""
    )
    body = (
        '<div class="shell">\n'
        f"{header}\n"
        "<main>\n"
        '<p class="back-link"><a href="../../index.html">← 返回全部题目</a></p>\n'
        '<header class="page-head">\n'
        '  <p class="eyebrow">成稿指南 · AI 辅助整理</p>\n'
        f'  <div class="page-title-row"><h1>{html.escape(leaf.title, quote=True)}</h1>'
        '<span class="tag tag-done">成稿</span></div>\n'
        f"  {note_html}\n"
        f'  <p class="disclaimer compact"><strong>说明：</strong>{html.escape(SITE_DISCLAIMER, quote=True)}</p>\n'
        "</header>\n"
        f"{_steps_nav('06', True)}\n"
        '<article class="markdown guide-body" id="step-06">\n'
        f"{render_markdown(docs['06-guide.md'])}\n"
        "</article>\n"
        f"{_render_sources(sources)}\n"
        '<p class="back-link bottom"><a href="../../index.html">← 返回全部题目</a></p>\n'
        "</main>\n"
        f"{_footer('../../index.html')}\n"
        "</div>"
    )
    return _document(f"{leaf.title} · {SITE_NAME}", body)


def render_step_page(leaf: Leaf, step, content: str) -> str:
    no, md_name, label = step
    header = _header("../../index.html")
    body = (
        '<div class="shell">\n'
        f"{header}\n"
        "<main>\n"
        '<p class="back-link"><a href="index.html">← 返回指南</a></p>\n'
        '<header class="page-head">\n'
        f'  <p class="eyebrow">{html.escape(leaf.title, quote=True)} · 六步成稿</p>\n'
        f'  <h1><span class="step-no">{no}</span> {html.escape(label, quote=True)}</h1>\n'
        f'  <p class="disclaimer compact"><strong>说明：</strong>{html.escape(SITE_DISCLAIMER, quote=True)}</p>\n'
        "</header>\n"
        f"{_steps_nav(no, False)}\n"
        f'<article class="markdown" id="step-{no}">\n'
        f"{render_markdown(content)}\n"
        "</article>\n"
        '<p class="back-link bottom"><a href="index.html">← 返回指南首页</a></p>\n'
        "</main>\n"
        f"{_footer('../../index.html')}\n"
        "</div>"
    )
    return _document(f"{no} {label} · {leaf.title} · {SITE_NAME}", body)


# ---------------------------------------------------------------------------
# 导出流程（暂存 -> 自检 -> 原子替换）
# ---------------------------------------------------------------------------


def _write_text(path: Path, text: str) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def _check_out_path(source: Path, out: Path) -> None:
    if not out.name or out.name in (".", ".."):
        raise ExportError("输出目录名无效，请传入明确的目录名（例如 site）")
    source_res = source.resolve()
    out_res = out.resolve()
    if out_res == Path.cwd().resolve() or out_res.parent == out_res:
        raise ExportError("输出目录不能是当前工作目录或文件系统根目录")
    if out_res == source_res or out_res in source_res.parents:
        raise ExportError("输出目录不能是源目录本身或其父目录")
    for protected in (source_res / "data", source_res / "runs"):
        if out_res == protected or protected in out_res.parents:
            raise ExportError("输出目录不能位于源目录的 data/ 或 runs/ 内")
    if out.is_symlink():
        raise ExportError("输出路径不能是符号链接")
    if out.exists() and not out.is_dir():
        raise ExportError("输出路径已存在且不是目录")


def _publish_stage(stage: Path, out: Path) -> None:
    backup: Path | None = None
    if out.exists():
        backup = Path(tempfile.mkdtemp(prefix=f".{out.name}.old-", dir=str(out.parent)))
        os.rmdir(backup)
        os.replace(out, backup)
    try:
        os.replace(stage, out)
    except OSError:
        if backup is not None and backup.exists() and not out.exists():
            try:
                os.replace(backup, out)
            except OSError:
                pass
        raise ExportError("无法写入输出目录，未更新产物")
    if backup is not None:
        shutil.rmtree(backup, ignore_errors=True)


def _audit_stage(stage: Path, out_label: str) -> list[tuple[str, list[str]]]:
    issues: list[tuple[str, list[str]]] = []
    for dirpath, dirnames, filenames in os.walk(stage, followlinks=False):
        dirnames.sort()
        for filename in sorted(filenames):
            if not filename.lower().endswith(".html"):
                continue
            path = Path(dirpath) / filename
            rel = path.relative_to(stage).as_posix()
            try:
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeError):
                issues.append((f"{out_label}/{rel}", ["unreadable-output"]))
                continue
            cats = scan_text(text)
            if cats:
                issues.append((f"{out_label}/{rel}", cats))
    return issues


def _read_selected_content(leaf_map: dict[str, Leaf], selections: dict[str, RunSelection], source_resolved: Path):
    docs_by_qid: dict[str, dict[str, str]] = {}
    sources_by_qid: dict[str, SourceSection] = {}
    issues: list[tuple[str, list[str]]] = []

    for qid, leaf in leaf_map.items():
        selection = selections.get(qid)
        if selection is None:
            leaf.completed = False
            continue
        leaf.completed = True
        docs: dict[str, str] = {}
        for md_name in MD_FILES:
            md_path = selection.artifacts_dir / md_name
            rel = selection.report_rel(md_name)
            if md_path.is_symlink() or not md_path.is_file() or not _is_within(md_path, source_resolved):
                raise ExportError(f"无法读取成稿文件：{rel}")
            try:
                raw = md_path.read_text(encoding="utf-8-sig")
            except (OSError, UnicodeError):
                raise ExportError(f"无法读取成稿文件：{rel}")
            found = set(scan_credentials(raw))  # 即使在待移除附录里，凭证格式也需要人工检查
            cleaned = strip_internal_appendices(raw)
            found.update(scan_text(cleaned))
            if found:
                issues.append((rel, _order_categories(found)))
            docs[md_name] = cleaned
        docs_by_qid[qid] = docs

        sources_path = selection.artifacts_dir / "03-sources.json"
        sources_rel = selection.report_rel("03-sources.json")
        if (
            sources_path.is_symlink()
            or not sources_path.is_file()
            or not _is_within(sources_path, source_resolved)
        ):
            sources_by_qid[qid] = SourceSection(mode="missing")
        else:
            try:
                raw_sources = sources_path.read_text(encoding="utf-8-sig")
            except (OSError, UnicodeError):
                sources_by_qid[qid] = SourceSection(mode="missing")
            else:
                cats = scan_text(raw_sources)
                if cats:
                    issues.append((sources_rel, cats))
                sources_by_qid[qid] = _parse_sources(raw_sources)

    return docs_by_qid, sources_by_qid, issues


def export_site(source_arg: str, out_arg: str) -> dict:
    source = Path(source_arg)
    out = Path(out_arg)
    if not source.exists() or not source.is_dir():
        raise ExportError("源目录不存在或不是目录")
    source_resolved = source.resolve()
    _check_out_path(source, out)

    tree = _load_questions(source, source_resolved)
    all_leaves = _iter_leaves(tree)
    leaf_map = {leaf.qid: leaf for leaf in all_leaves}

    issues: list[tuple[str, list[str]]] = []
    meta_cats = set()
    for text in _metadata_texts(tree):
        meta_cats.update(scan_text(text))
    if meta_cats:
        issues.append(("data/questions.json", _order_categories(meta_cats)))

    selections = _select_runs(source, source_resolved, set(leaf_map))
    docs_by_qid, sources_by_qid, content_issues = _read_selected_content(
        leaf_map, selections, source_resolved
    )
    issues.extend(content_issues)

    if issues:
        raise ContentBlocked(issues)

    stats = _site_stats(tree)
    out_parent = out.parent if str(out.parent) else Path(".")
    try:
        out_parent.mkdir(parents=True, exist_ok=True)
        stage = Path(tempfile.mkdtemp(prefix=f".{out.name or 'site'}.tmp-", dir=str(out_parent)))
    except OSError:
        raise ExportError("无法创建临时输出目录")

    try:
        (stage / "q").mkdir(parents=True, exist_ok=True)
        _write_text(stage / "index.html", render_index(tree))
        for leaf in all_leaves:
            if not leaf.completed:
                continue
            qdir = stage / "q" / leaf.qid
            qdir.mkdir(parents=True, exist_ok=True)
            _write_text(
                qdir / "index.html",
                render_guide_page(leaf, docs_by_qid[leaf.qid], sources_by_qid[leaf.qid]),
            )
            for step in STEP_DEFS:
                if step[0] == "06":
                    continue
                _write_text(
                    qdir / (step[1][:-3] + ".html"),
                    render_step_page(leaf, step, docs_by_qid[leaf.qid][step[1]]),
                )

        out_label = out.name or "site"
        stage_issues = _audit_stage(stage, out_label)
        if stage_issues:
            raise ContentBlocked(stage_issues)

        _publish_stage(stage, out)
        stage = None
    except ContentBlocked:
        raise
    except ExportError:
        raise
    except OSError:
        raise ExportError("写入输出目录失败，未更新产物")
    finally:
        if stage is not None and stage.exists():
            shutil.rmtree(stage, ignore_errors=True)

    return stats


def _print_blocked(issues: list[tuple[str, list[str]]]) -> None:
    seen: set[tuple[str, str]] = set()
    rows: list[tuple[str, str]] = []
    for path, cats in issues:
        for cat in cats:
            key = (path, cat)
            if key not in seen:
                seen.add(key)
                rows.append(key)
    # 固定类别排序，避免不同文件之间顺序漂移
    rows.sort(key=lambda row: (row[0], CATEGORY_ORDER.index(row[1]) if row[1] in CATEGORY_ORDER else 99, row[1]))
    for path, cat in rows:
        print(f"[阻断] {path} 类别={cat}", file=sys.stderr)
    print(
        f"导出已阻止：发现 {len(rows)} 项需人工检查的内容，未更新输出目录。",
        file=sys.stderr,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="牛逼How 静态导出器：把 SOURCE 中的成稿导出为可离线部署的静态站点。"
    )
    parser.add_argument("--source", required=True, help="源目录（包含 data/ 与 runs/）")
    parser.add_argument("--out", required=True, help="输出目录（例如 site）")
    args = parser.parse_args(argv)
    try:
        stats = export_site(args.source, args.out)
    except ContentBlocked as exc:
        _print_blocked(exc.issues)
        return 2
    except ExportError as exc:
        print(f"[错误] {exc}", file=sys.stderr)
        return 1
    except Exception:
        # 不打印异常详情/内容，避免把敏感命中值带入日志
        print("[错误] 导出失败：内部错误（未输出细节）。", file=sys.stderr)
        return 1
    print(
        f"导出完成：共 {stats['total']} 题，成稿 {stats['completed']}，"
        f"待补 {stats['pending']}，分类 {stats['categories']}。"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
