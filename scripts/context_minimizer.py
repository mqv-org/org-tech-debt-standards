import re

TS_JS_EXTS = {"ts", "tsx", "js", "jsx", "mts", "cts"}
JAVA_LIKE_EXTS = {"java", "kt", "kts"}


def _compact_imports(code: str, ext: str) -> str:
    if ext in TS_JS_EXTS:
        code = re.sub(
            r"import\s*\{([^}]+)\}\s*from\s*(['\"][^'\"]+['\"])\s*;?",
            lambda m: f"import {{{','.join(x.strip() for x in m.group(1).split(',') if x.strip())}}} from {m.group(2)};",
            code,
        )

    def replace_block(match: re.Match[str]) -> str:
        lines = [l.strip() for l in match.group(0).strip().splitlines() if l.strip()]
        if len(lines) <= 2:
            return "\n".join(lines) + "\n"
        items = [
            re.sub(r"^import\s+(?:static\s+|type\s+)?|[\s;]+$", "", l)
            for l in lines
        ]
        return f"imports({len(items)}): {' | '.join(items)}\n"

    return re.sub(
        r"(?:^[ \t]*import\s+[^\n]+\n){3,}",
        replace_block,
        code,
        flags=re.MULTILINE,
    )


def _collapse_trivial_accessors(code: str) -> str:
    code = re.sub(
        r"(?:public|private|protected)?\s*[\w<>\[\]]+\s+get[A-Z]\w*\(\)\s*\{\s*return\s+(?:this\.)?\w+;\s*\}",
        "",
        code,
    )
    code = re.sub(
        r"(?:public|private|protected)?\s*void\s+set[A-Z]\w*\([\w<>\[\]]+\s+(\w+)\)\s*\{\s*this\.\w+\s*=\s*\1;\s*\}",
        "",
        code,
    )
    return code


def _tighten_syntax(code: str) -> str:
    code = re.sub(r"\s*([{}()\[\];,:])\s*", r"\1", code)
    code = re.sub(r"\s*(=|==|===|!=|!==|<=|>=|\+=|-=|\*=|/=|&&|\|\||\?\?|->|=>)\s*", r"\1", code)
    code = re.sub(r"\b(if|for|while|switch|catch|return|throw|new|await|typeof|instanceof)\(", r"\1 (", code)
    return code


def _minify_source_block(code: str, filename: str) -> str:
    if not code.strip():
        return ""

    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if ext in {"yml", "yaml", "md", "txt", "properties", "toml", "ini", "json", "xml"}:
        lines = [re.sub(r"^[ \t]+", " ", l.rstrip()) for l in code.splitlines() if l.strip()]
        return "\n".join(lines).strip()

    protected: list[str] = []

    def save_protected(match: re.Match[str]) -> str:
        val = match.group(0)
        # Compacta espacios sobrantes al final de línea dentro de bloques multilínea o comentarios
        if val.startswith(('"""', "`", "/*")):
            val = re.sub(r"[ \t]+\n", "\n", val)
        protected.append(val)
        return f"__PROT_{len(protected) - 1}__"

    # Protege strings, template literals, comentarios de bloque y comentarios de línea en una sola pasada
    code = re.sub(
        r'("""[\s\S]*?"""|`(?:\\.|[^`\\])*`|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|/\*[\s\S]*?\*/|//[^\n]*)',
        save_protected,
        code,
    )

    if ext in JAVA_LIKE_EXTS or not ext:
        code = re.sub(r"^\s*package\s+[\w.]+;\s*$", "", code, flags=re.MULTILINE)
        code = re.sub(r"@Override\b\s*", "", code)

    code = _compact_imports(code, ext)

    lines = [l.strip() for l in code.splitlines() if l.strip()]
    code = "\n".join(lines)
    code = re.sub(r"[ \t]+", " ", code)
    code = _tighten_syntax(code)
    code = _collapse_trivial_accessors(code)

    for i, item in enumerate(protected):
        code = code.replace(f"__PROT_{i}__", item)

    return code.strip()


def minimize_context_for_llm(text: str, is_audit: bool) -> str:
    if not text:
        return text

    lines = [line.rstrip() for line in text.splitlines()]
    normalized = "\n".join(lines)

    is_diff = "\ndiff --git " in normalized or normalized.startswith("diff --git ")
    if is_diff or not is_audit:
        return re.sub(r"\n{3,}", "\n\n", normalized).strip()

    header_pattern = re.compile(
        r"^((?:===|---)\s*FILE:\s*.+?\s*(?:===|---)?)\s*$", re.MULTILINE
    )
    parts = header_pattern.split(normalized)
    if len(parts) == 1:
        return _minify_source_block(normalized, filename="").strip()

    result: list[str] = []
    if parts[0].strip():
        result.append(re.sub(r"\n{3,}", "\n\n", parts[0]).strip())

    for i in range(1, len(parts), 2):
        header = parts[i].strip()
        content = parts[i + 1] if i + 1 < len(parts) else ""
        match = re.search(r"FILE:\s*(.+?)(?:\s*(?:===|---))?$", header)
        filename = match.group(1).strip() if match else ""
        minified_content = _minify_source_block(content, filename)
        if minified_content:
            result.append(f"{header}\n{minified_content}")

    return "\n".join(result).strip()
