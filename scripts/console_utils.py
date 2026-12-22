#!/usr/bin/env python3
"""Shared console helpers with graceful zero-dependency fallback when Rich is unavailable."""
import re
import sys

# Known Rich style tokens used by repository scripts so literal bracketed text
# (e.g. "[skip ci]", "[0]") is preserved in fallback output.
_RICH_STYLE_TOKENS = {
    "info",
    "warning",
    "danger",
    "success",
    "bold",
    "dim",
    "italic",
    "underline",
    "cyan",
    "yellow",
    "red",
    "green",
    "magenta",
    "white",
    "blue",
    "black",
}


def _strip_rich_markup(text):
    """Removes known Rich markup tags while preserving unrelated bracketed text."""
    def _replace(match):
        inner = match.group(1).strip()
        if not inner:
            return match.group(0)
        tokens = inner.split()
        if all(tok in _RICH_STYLE_TOKENS for tok in tokens):
            return ""
        return match.group(0)

    return re.sub(r"\[/?([^\[\]]+)\]", _replace, str(text))


try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.theme import Theme

    custom_theme = Theme({
        "info": "cyan",
        "warning": "yellow",
        "danger": "bold red",
        "success": "bold green",
    })
    console = Console(theme=custom_theme)
except ImportError:
    class Theme:
        def __init__(self, theme_dict=None):
            self.styles = theme_dict or {}

    class Panel:
        def __init__(self, renderable, title="", border_style=""):
            self.renderable = renderable
            self.title = title

        def __str__(self):
            clean_text = _strip_rich_markup(self.renderable)
            clean_title = _strip_rich_markup(self.title)
            lines = clean_text.splitlines()
            max_w = max((len(line) for line in lines), default=40)
            t_header = f" [ {clean_title} ] " if clean_title else ""
            w = max(max_w + 4, len(t_header) + 4, 46)
            top = f"┌{t_header}" + "─" * (w - len(t_header) - 2) + "┐"
            bot = "└" + "─" * (w - 2) + "┘"
            body = [f"│ {line:<{w - 4}} │" for line in lines]
            return "\n".join([top] + body + [bot])

    class Table:
        def __init__(self, title="", show_header=True, header_style=""):
            self.title = title
            self.columns = []
            self.rows = []

        def add_column(self, name, style="", justify="left"):
            self.columns.append(name)

        def add_row(self, *cells):
            self.rows.append([str(c) for c in cells])

        def __str__(self):
            lines = [f"--- {_strip_rich_markup(self.title)} ---"]
            if self.columns:
                lines.append(" | ".join(self.columns))
                lines.append("-" * 60)
            for row in self.rows:
                clean_row = [_strip_rich_markup(cell) for cell in row]
                lines.append(" | ".join(clean_row))
            return "\n".join(lines)

    class Console:
        def __init__(self, theme=None):
            self.theme = theme

        def print(self, *args, **kwargs):
            file = kwargs.get("file", sys.stdout)
            clean_args = []
            for arg in args:
                if isinstance(arg, (Panel, Table)):
                    clean_args.append(str(arg))
                else:
                    clean_args.append(_strip_rich_markup(arg))
            print(*clean_args, file=file)

    console = Console()
