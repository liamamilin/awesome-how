#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""本地检查导出站点（仅使用 Python 标准库）。

用法:
    python3 check.py site
    python3 check.py --site site

检查:
  1. 全部 HTML 的内部 href/src 等引用：相对路径、目标存在、页内锚点存在；
  2. 外链只允许出现在 <a>/<area> 的 http(s) href；外部脚本/样式/图片引用会报错；
  3. 所有 HTML 的凭证、邮箱、电话、私有绝对路径、未经审查的内部标记。

只输出“文件路径 + 类别”，不输出命中的敏感值，也不回显 href 原文。
"""

from __future__ import annotations

import argparse
import os
import posixpath
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit

from export import CATEGORY_ORDER, scan_text

LINK_CATEGORY_ORDER = (
    "broken-internal-link",
    "broken-anchor",
    "absolute-internal-href",
    "href-escapes-site",
    "non-relative-url",
    "unsafe-href",
    "external-dependency",
    "unsafe-base-href",
    "unsafe-symlink",
    "invalid-href",
    "no-html-files",
)


class _Collector(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.refs: list[tuple[str, str, str]] = []
        self.ids: set[str] = set()
        self.has_base = False

    def handle_starttag(self, tag, attrs):
        tag = (tag or "").lower()
        values: dict[str, str] = {}
        for key, value in attrs:
            if key is None or value is None:
                continue
            key = key.lower()
            if key not in values:
                values[key] = value
        if tag == "base":
            self.has_base = True
        if values.get("id"):
            self.ids.add(values["id"])
        if tag == "a" and values.get("name"):
            self.ids.add(values["name"])
        for attr in ("href", "src", "poster", "action"):
            if attr in values:
                self.refs.append((tag, attr, values[attr]))

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except (OSError, ValueError):
        return False


def audit_site(site_arg: str) -> tuple[int, list[tuple[str, str]]]:
    """返回 (HTML 文件数量, [(相对路径, 类别), ...])。不打印、不返回命中值。"""
    root = Path(site_arg)
    if not root.is_dir():
        raise FileNotFoundError("site directory not found")
    root_resolved = root.resolve()

    html_files: list[Path] = []
    issues: set[tuple[str, str]] = set()

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        dirnames[:] = [d for d in dirnames if not (Path(dirpath) / d).is_symlink()]
        for filename in sorted(filenames):
            if not filename.lower().endswith((".html", ".htm")):
                continue
            path = Path(dirpath) / filename
            rel = path.relative_to(root).as_posix()
            if path.is_symlink():
                issues.add((rel, "unsafe-symlink"))
                continue
            if not path.is_file() or not _is_within(path, root_resolved):
                issues.add((rel, "unsafe-symlink"))
                continue
            html_files.append(path)

    docs: dict[str, dict] = {}
    for path in html_files:
        rel = path.relative_to(root).as_posix()
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            issues.add((rel, "invalid-href"))
            docs[rel] = {"refs": [], "ids": set(), "has_base": False}
            continue

        for category in scan_text(text):
            issues.add((rel, category))

        collector = _Collector()
        try:
            collector.feed(text)
            collector.close()
        except Exception:
            issues.add((rel, "invalid-href"))
        docs[rel] = {
            "refs": collector.refs,
            "ids": collector.ids,
            "has_base": collector.has_base,
        }

    if not html_files:
        issues.add((".", "no-html-files"))

    def validate_ref(doc_rel: str, tag: str, attr: str, raw: str) -> str | None:
        value = raw.strip()
        low = value.lower()

        # 外部 http(s) 链接只允许作为 <a>/<area> 的 href；脚本/样式/图片外链一律不允许
        if low.startswith("http://") or low.startswith("https://"):
            if tag in ("a", "area") and attr == "href":
                try:
                    parsed = urlsplit(value)
                except ValueError:
                    return "unsafe-href"
                if parsed.scheme.lower() in ("http", "https") and parsed.netloc:
                    return None
            return "external-dependency"

        if low.startswith("//"):
            return "non-relative-url"
        if value.startswith("/") or value.startswith("\\"):
            return "absolute-internal-href"

        try:
            parsed = urlsplit(value)
        except ValueError:
            return "invalid-href"
        if parsed.scheme:
            # mailto:、tel:、javascript:、data:、file: 等都不作为站内链接
            return "unsafe-href"

        fragment = ""
        path_part = parsed.path
        if path_part:
            if "\\" in path_part:
                return "invalid-href"
            decoded = unquote(path_part)
            if decoded.startswith("/") or decoded.startswith("\\"):
                return "absolute-internal-href"
            if any(ord(ch) < 32 or ord(ch) == 127 for ch in decoded):
                return "invalid-href"
            joined = posixpath.normpath(posixpath.join(posixpath.dirname(doc_rel), decoded))
            if joined == ".." or joined.startswith("../") or joined.startswith("/"):
                return "href-escapes-site"
            target_rel = joined
            if target_rel in ("", "."):
                target_rel = doc_rel
            ends_with_slash = decoded.endswith("/")
        else:
            # 空 href、#fragment、?query 均指向当前文档
            target_rel = doc_rel
            ends_with_slash = False

        fragment = unquote(parsed.fragment or "")
        target_path = root / target_rel

        # 指向目录或以 / 结尾时，按静态站惯例解析到目录下 index.html
        if ends_with_slash or target_path.is_dir():
            if target_rel in ("", "."):
                target_rel = "index.html"
            else:
                target_rel = posixpath.join(target_rel, "index.html")
            target_path = root / target_rel

        if not _is_within(target_path, root_resolved):
            return "href-escapes-site"
        if not target_path.exists() or not target_path.is_file():
            return "broken-internal-link"
        if target_path.is_symlink() and not _is_within(target_path, root_resolved):
            return "unsafe-symlink"

        if fragment and target_rel.lower().endswith((".html", ".htm")):
            target_doc = docs.get(target_rel)
            if target_doc is not None and fragment not in target_doc["ids"]:
                return "broken-anchor"
        return None

    for doc_rel in sorted(docs):
        doc = docs[doc_rel]
        if doc["has_base"]:
            issues.add((doc_rel, "unsafe-base-href"))
        for tag, attr, raw in doc["refs"]:
            category = validate_ref(doc_rel, tag, attr, raw)
            if category:
                issues.add((doc_rel, category))

    # 先按路径，再按固定类别顺序
    ordered = sorted(
        issues,
        key=lambda item: (
            item[0],
            (0, LINK_CATEGORY_ORDER.index(item[1]), item[1])
            if item[1] in LINK_CATEGORY_ORDER
            else (1, CATEGORY_ORDER.index(item[1]), item[1])
            if item[1] in CATEGORY_ORDER
            else (2, 99, item[1]),
        ),
    )
    return len(html_files), ordered


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="检查牛逼How 导出站点的内部链接与敏感模式。")
    parser.add_argument("site", nargs="?", help="站点目录（默认 site）")
    parser.add_argument("--site", dest="site_opt", help="站点目录（可选写法）")
    args = parser.parse_args(argv)
    site_arg = args.site_opt or args.site or "site"
    try:
        file_count, issues = audit_site(site_arg)
    except FileNotFoundError:
        print("[错误] 站点目录不存在或不是目录。", file=sys.stderr)
        return 1
    except Exception:
        print("[错误] 检查失败：内部错误（未输出细节）。", file=sys.stderr)
        return 1

    if issues:
        for rel, category in issues:
            print(f"[问题] {rel} 类别={category}")
        print(f"检查 {file_count} 个 HTML 文件：发现 {len(issues)} 项问题。")
        return 1
    print(f"检查 {file_count} 个 HTML 文件：通过（内部链接与敏感模式均未发现问题）。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
