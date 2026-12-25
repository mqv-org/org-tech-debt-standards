import re

def _extract_diff_path(header: str) -> str:
    match = re.match(
        r'^diff --git\s+(?:"?[a-zA-Z]/(.+?)"?)\s+(?:"?[a-zA-Z]/(.+?)"?)$',
        header.strip(),
    )
    if match:
        a_path = match.group(1).strip()
        b_path = match.group(2).strip()
        return b_path if b_path != "/dev/null" else a_path

    b_idx = header.rfind(" b/")
    if b_idx != -1:
        return header[b_idx + 3 :].strip().strip('"')
    return ""


def _compact_imports(code: str) -> str:
    def replace_block(match: re.Match[str]) -> str:
        lines = [line.strip() for line in match.group(0).strip().splitlines() if line.strip()]
        if len(lines) <= 2:
            return "\n".join(lines) + "\n"
        items = [re.sub(r"^import\s+(?:static\s+)?|;$", "", line) for line in lines]
        return f"imports({len(items)}): {','.join(items)}\n"

    return re.sub(
        r"(?:^[ \t]*import\s+[^\n]+\n){3,}",
        replace_block,
        code,
        flags=re.MULTILINE,
    )


def _minify_source_block(code: str, filename: str) -> str:
    if not code.strip():
        return ""

    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if ext in {"yml", "yaml", "md", "txt", "properties", "toml", "ini"}:
        return re.sub(r"\n{2,}", "\n", code).strip()

    is_python = ext == "py" or (not ext and re.search(r"^\s*def\s+\w+\s*\(", code, re.MULTILINE))

    strings: list[str] = []

    def save_string(match: re.Match[str]) -> str:
        strings.append(match.group(0))
        return f"__STR_{len(strings) - 1}__"

    code = re.sub(
        r'("""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\')',
        save_string,
        code,
    )

    if is_python:
        code = re.sub(r"#.*", "", code)
        lines = [line.rstrip() for line in code.splitlines() if line.strip()]
        code = "\n".join(lines)
    else:
        code = re.sub(r"/\*[\s\S]*?\*/", "", code)
        code = re.sub(r"//.*", "", code)
        code = _compact_imports(code)
        lines = [line.strip() for line in code.splitlines() if line.strip()]
        code = "\n".join(lines)
        code = re.sub(r"[ \t]+", " ", code)

    for i, s in enumerate(strings):
        code = code.replace(f"__STR_{i}__", s)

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
