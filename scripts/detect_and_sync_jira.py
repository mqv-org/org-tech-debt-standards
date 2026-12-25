import fnmatch
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any

import requests
import yaml
import re

ALLOWED_DEFAULT_CATEGORIES = {
    "design_and_soft_code",
    "documentation_and_knowledge",
    "test_quality_and_edge_cases",
    "observability_and_diagnostics",
}

SEVERITY_RANK = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def load_yaml_file(path_str: str | None, required: bool = False) -> dict[str, Any] | None:
    if not path_str:
        if required:
            raise ValueError("Ruta de archivo YAML requerida no proporcionada.")
        return None
    path = Path(path_str)
    if not path.exists():
        if required:
            raise FileNotFoundError(f"No se encontró el archivo requerido: {path}")
        return None
    with path.open("r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def get_evaluation_config(org_rules: dict[str, Any], repo_rules: dict[str, Any] | None) -> dict[str, Any]:
    defaults = org_rules.get("evaluation_defaults") or {}
    enforcement = org_rules.get("enforcement") or {}

    configured_categories = set(enforcement.get("allowed_categories") or [])
    allowed_categories = (configured_categories & ALLOWED_DEFAULT_CATEGORIES) or ALLOWED_DEFAULT_CATEGORIES

    min_sev = str(defaults.get("min_severity_to_create_jira") or "medium").strip().lower()
    if min_sev not in SEVERITY_RANK:
        min_sev = "medium"

    raw_cat_exclusions = defaults.get("category_exclusions") or {}
    category_exclusions: dict[str, list[str]] = {}
    if isinstance(raw_cat_exclusions, dict):
        for cat, globs in raw_cat_exclusions.items():
            cat_key = str(cat).strip()
            if cat_key in allowed_categories and isinstance(globs, list):
                category_exclusions[cat_key] = [
                    str(p).strip() for p in globs if str(p).strip()
                ]

    return {
        "allowed_categories": allowed_categories,
        "allow_repo_override": bool(enforcement.get("allow_repo_override", False)),
        "merge_strategy": str(enforcement.get("merge_strategy") or "strict_union").strip(),
        "min_severity_to_create_jira": min_sev,
        "max_findings_per_pr": int(defaults.get("max_findings_per_pr") or 10),
        "max_findings_per_audit_batch": int(defaults.get("max_findings_per_audit_batch") or 25),
        "global_exclusions": [str(p).strip() for p in (defaults.get("global_exclusions") or []) if str(p).strip()],
        "category_exclusions": category_exclusions,
        "repo_context": (repo_rules or {}).get("repo_context") or {},
    }
    
def load_merged_rules(org_rules: dict[str, Any], repo_rules: dict[str, Any] | None) -> list[dict[str, Any]]:
    cfg = get_evaluation_config(org_rules, repo_rules)
    allowed_categories: set[str] = cfg["allowed_categories"]
    allow_override: bool = cfg["allow_repo_override"]

    merged_by_id: dict[str, dict[str, Any]] = {}

    # 1. Reglas generales de la organización (siempre obligatorias y sin sobrescritura por defecto)
    for rule in org_rules.get("rules") or []:
        rule_id = str(rule.get("id") or "").strip()
        category = str(rule.get("category") or "").strip()
        if not rule_id or category not in allowed_categories:
            continue
        merged_by_id[rule_id] = {
            **rule,
            "id": rule_id,
            "category": category,
            "origin": "organization",
            "mandatory": True,
        }

    # 2. Reglas adicionales del repositorio ("extra_rules" en additive_only / strict_union)
    repo_merge_behavior = str((repo_rules or {}).get("merge_behavior") or "additive_only").strip()
    if repo_rules and repo_merge_behavior in {"additive_only", "strict_union"}:
        for rule in repo_rules.get("extra_rules") or []:
            rule_id = str(rule.get("id") or "").strip()
            category = str(rule.get("category") or "").strip()
            if not rule_id or category not in allowed_categories:
                continue
            if rule_id.startswith("ORG-") or (rule_id in merged_by_id and not allow_override):
                continue
            merged_by_id[rule_id] = {
                **rule,
                "id": rule_id,
                "category": category,
                "origin": "repository",
                "mandatory": bool(rule.get("mandatory", False)),
            }

    return list(merged_by_id.values())


def is_excluded_path(
    file_path: str,
    exclusions: list[str],
    category_exclusions: dict[str, list[str]] | None = None,
    category: str | None = None,
) -> bool:
    normalized = file_path.strip().lstrip("./").replace("\\", "/")
    if not normalized:
        return False
        
    effective_exclusions = list(exclusions)
    if category and category_exclusions:
        effective_exclusions.extend(category_exclusions.get(category, []))
    
    for pattern in effective_exclusions:
        pat = pattern.strip().lstrip("./").replace("\\", "/")
        if not pat:
            continue
        # Si termina en '/', excluir todo lo que esté dentro
        if pat.endswith("/"):
            if normalized.startswith(pat):
                return True
            continue
        # Match exacto de prefijo para patrones tipo "carpeta/**"
        if pat.endswith("/**"):
            prefix = pat[:-3]
            if normalized == prefix or normalized.startswith(prefix + "/"):
                return True
        if fnmatch.fnmatch(normalized, pat):
            return True
        if pat.startswith("**/") and fnmatch.fnmatch(normalized, pat[3:]):
            return True
        # Coincidencia por segmento de carpeta (ej. "node_modules" o "generated")
        if "/" not in pat and "*" not in pat and pat in normalized.split("/"):
            return True
    return False

def read_target_content(content_file: str | None) -> str:
    if not content_file:
        raise ValueError("Debes indicar TARGET_CONTENT_FILE con el diff o contexto a analizar.")
    path = Path(content_file)
    if not path.exists():
        raise FileNotFoundError(f"No existe el archivo de contenido objetivo: {path}")
    return path.read_text(encoding="utf-8", errors="replace")

def _extract_diff_path(header: str) -> str:
    match = re.match(
        r'^diff --git\s+(?:"?[a-zA-Z]/(.+?)"?)\s+(?:"?[a-zA-Z]/(.+?)"?)$',
        header.strip(),
    )
    if match:
        a_path = match.group(1).strip()
        b_path = match.group(2).strip()
        return b_path if b_path != "/dev/null" else a_path

    # Fallback para rutas con espacios o prefijos no estándar
    b_idx = header.rfind(" b/")
    if b_idx != -1:
        return header[b_idx + 3 :].strip().strip('"')
    return ""
    
def filter_excluded_content(content: str, exclusions: list[str]) -> str:
    if not content:
        return content

    filtered = content
    removed_blocks = 0

    if exclusions:
        # Caso 1: Diff unificado de Git
        if "\ndiff --git " in filtered or filtered.startswith("diff --git "):
            parts = re.split(r"(?=^diff --git )", filtered, flags=re.MULTILINE)
            kept_parts: list[str] = []
            for part in parts:
                if not part.strip():
                    continue
                candidate_path = _extract_diff_path(part.splitlines()[0])
                if candidate_path and is_excluded_path(candidate_path, exclusions):
                    removed_blocks += 1
                    continue
                kept_parts.append(part)
            filtered = "".join(kept_parts)

        # Caso 2: Bloques delimitados por "=== FILE: ruta ==="
        else:
            section_pattern = re.compile(
                r"(?=^(?:===|---)\s*FILE:\s*.+?(?:\s*(?:===|---))?\s*$)",
                re.MULTILINE,
            )
            if section_pattern.search(filtered):
                sections = section_pattern.split(filtered)
                kept_sections: list[str] = []
                for sec in sections:
                    if not sec.strip():
                        continue
                    first_line = sec.splitlines()[0]
                    file_match = re.match(
                        r"^(?:===|---)\s*FILE:\s*(.+?)\s*(?:===|---)?$",
                        first_line,
                    )
                    if file_match and is_excluded_path(file_match.group(1).strip(), exclusions):
                        removed_blocks += 1
                        continue
                    kept_sections.append(sec)
                filtered = "\n".join(kept_sections)

    if removed_blocks:
        print(f"filter_excluded_content: descartados {removed_blocks} bloques por global_exclusions.")

    return filtered

def minimize_context_for_llm_old(text: str, is_audit: bool) -> str:
    if not text:
        return text

    # Quitar espacios finales por línea (seguro en diffs y archivos)
    lines = [line.rstrip() for line in text.splitlines()]
    normalized = "\n".join(lines)

    # En diffs unificados no se tocan sangrías ni saltos estructurales; solo exceso de líneas en blanco
    is_diff = "\ndiff --git " in normalized or normalized.startswith("diff --git ")
    if is_diff or not is_audit:
        return re.sub(r"\n{3,}", "\n\n", normalized).strip()

    # En modo audit con bloques === FILE: ... ===, limpiar líneas separadoras vacías excesivas
    normalized = re.sub(r"\n{3,}", "\n\n", normalized)
    normalized = re.sub(
        r"^(?:===|---)\s*FILE:\s*.+?\s*(?:===|---)?\s*\n\s*\n",
        lambda m: m.group(0).splitlines()[0] + "\n",
        normalized,
        flags=re.MULTILINE,
    )
    return normalized.strip()

def minimize_context_for_llm(text: str, is_audit: bool) -> str:
    if not text:
        return text

    # 1. Normalizar saltos de línea y quitar espacios finales por línea
    lines = [line.rstrip() for line in text.splitlines()]
    normalized = "\n".join(lines)

    # 2. En diffs unificados no se tocan sangrías ni saltos estructurales
    is_diff = "\ndiff --git " in normalized or normalized.startswith(
        "diff --git "
    )
    if is_diff or not is_audit:
        return re.sub(r"\n{3,}", "\n\n", normalized).strip()

    # 3. En modo audit: dividir por cabeceras de archivo para minificar cada bloque por separado
    header_pattern = re.compile(
        r"^((?:===|---)\s*FILE:\s*.+?\s*(?:===|---)?)\s*$", re.MULTILINE
    )
    parts = header_pattern.split(normalized)

    # Si no hay cabeceras FILE:, minificar todo el texto como un único bloque
    if len(parts) == 1:
        return _minify_source_block(normalized, filename="").strip()

    result = []
    # parts[0] es cualquier texto previo al primer FILE:
    if parts[0].strip():
        result.append(re.sub(r"\n{3,}", "\n\n", parts[0]).strip())

    # Iterar en pares: (cabecera, contenido_del_archivo)
    for i in range(1, len(parts), 2):
        header = parts[i].strip()
        content = parts[i + 1] if i + 1 < len(parts) else ""

        # Extraer extensión del archivo desde la cabecera (ej. .java, .py, .ts)
        match = re.search(r"FILE:\s*(.+?)(?:\s*(?:===|---))?$", header)
        filename = match.group(1).strip() if match else ""

        minified_content = _minify_source_block(content, filename)
        if minified_content:
            result.append(f"{header}\n{minified_content}")

    return "\n".join(result).strip()


def _minify_source_block(code: str, filename: str) -> str:
    if not code.strip():
        return ""

    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""

    # No minificar agresivamente archivos de configuración o documentación donde la sangría importa
    if ext in {"yml", "yaml", "md", "txt", "properties", "toml", "ini"}:
        return re.sub(r"\n{2,}", "\n", code).strip()

    # Detectar si es Python (donde la indentación es sintáctica y no se debe borrar)
    is_python = ext == "py" or (
        not ext and re.search(r"^\s*def\s+\w+\s*\(", code, re.MULTILINE)
    )

    # 1. Proteger strings ("..." y '...') y text blocks ("""...""" y '''...''')
    strings = []

    def save_string(match):
        strings.append(match.group(0))
        return f"__STR_{len(strings)-1}__"

    code = re.sub(
        r'("""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\')',
        save_string,
        code,
    )

    if is_python:
        # En Python: quitar todos los comentarios # y líneas vacías, respetando la indentación
        code = re.sub(r"#.*", "", code)
        lines = [line.rstrip() for line in code.splitlines() if line.strip()]
        code = "\n".join(lines)
    else:
        # Lenguajes tipo C/Java/JS/TS/Go/Kotlin/C#:
        # 2. Eliminar todos los comentarios de bloque (/* ... */) y de línea (// ...)
        code = re.sub(r"/\*[\s\S]*?\*/", "", code)
        code = re.sub(r"//.*", "", code)

        # 3. Colapsar bloques repetitivos de imports manteniendo visibilidad de acoplamiento
        code = _compact_imports(code)

        # 4. Quitar indentación y líneas vacías
        lines = [line.strip() for line in code.splitlines() if line.strip()]
        code = "\n".join(lines)

        # 5. Comprimir espacios múltiples horizontales
        code = re.sub(r"[ \t]+", " ", code)

        # 6. Quitar espacios innecesarios alrededor de operadores y llaves (mantiene saltos de línea)
        code = re.sub(r"\s*([{}()\[\];,<>?:=+\-*/&|^!%])\s*", r"\1", code)

    # 7. Restaurar strings originales
    for i, s in enumerate(strings):
        code = code.replace(f"__STR_{i}__", s)

    return code.strip()

def _compact_imports(code: str) -> str:
    """Agrupa múltiples líneas de import consecutivas en una sola línea compacta."""

    def replace_block(match):
        lines = [
            l.strip() for l in match.group(0).strip().splitlines() if l.strip()
        ]
        if len(lines) <= 2:
            return "\n".join(lines) + "\n"
        items = [re.sub(r"^import\s+(?:static\s+)?|;$", "", l) for l in lines]
        return f"imports({len(items)}): {','.join(items)}\n"

    return re.sub(
        r"(?:^[ \t]*import\s+[^\n]+\n){3,}",
        replace_block,
        code,
        flags=re.MULTILINE,
    )

def analyze_with_llm(
    rules: list[dict[str, Any]],
    repo_context: dict[str, Any],
    context_text: str,
    repo_name: str,
    branch_name: str,
    is_audit: bool = False,
    max_content_chars: int | None = None,
) -> dict[str, Any]:
    
    minimized_context = minimize_context_for_llm(context_text, is_audit=is_audit)
    minimized_chars = len(minimized_context)

    if not minimized_context.strip():
        return {
            "findings": [],
            "llm_skipped": True,
            "llm_skip_reason": "empty_minimized_content",
            "minimized_chars": 0,
        }

    if max_content_chars is not None and minimized_chars > max_content_chars:
        reason = f"exceeded_max_content_chars ({minimized_chars} > {max_content_chars})"
        print("----------- init:mich -----------")
        print("minimized_context : ", minimized_context)
        print("----------- end:mich -----------")
        print(f"LLM omitido: {reason}.")
        return {
            "findings": [],
            "llm_skipped": True,
            "llm_skip_reason": reason,
            "minimized_chars": minimized_chars,
        }
    
    api_key = os.getenv("LLM_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("Falta LLM_API_KEY en el entorno.")

    base_url = os.getenv("LLM_BASE_URL", "https://api.groq.com/openai/v1").rstrip("/")
    model = os.getenv("LLM_MODEL", "openai/gpt-oss-120b")
    endpoint = f"{base_url}/chat/completions"

    llm_rules = (
        [
            {
                "id": r.get("id"),
                "category": r.get("category"),
                "severity": r.get("severity"),
                "title": r.get("title"),
                "detection_criteria": r.get("detection_criteria", []),
            }
            for r in rules
        ]
        if is_audit
        else rules
    )

    system_prompt = (
        "Eres un agente IA especializado en detección de deuda técnica. "
        "Analiza el código o diff entregado usando ÚNICAMENTE las reglas y criterios provistos. "
        "Respeta el contexto técnico del repositorio (lenguaje, versión, build tool, convenciones). "
        "No inventes reglas ni categorías fuera de las permitidas. "
        "Si el contenido viene en formato de diff unificado de Git o bloques '=== FILE: ... ===': "
        "(1) ignora metadatos de control de versiones ('diff --git', 'index', '---', '+++', '@@', líneas eliminadas '-'); "
        "(2) enfoca los hallazgos en el código presente o agregado en la versión nueva, usando las líneas removidas ('-') solo como contexto; "
        "(3) calcula 'line_start' y 'line_end' siempre usando la numeración del lado nuevo ('+' / archivo resultante, según los encabezados '@@ -old_start,old_count +new_start,new_count @@'), nunca la del archivo original; "
        "(4) en 'file_path', usa la ruta relativa limpia sin prefijos 'a/' ni 'b/'. "
        "Devuelve SIEMPRE un JSON válido con el esquema: "
        '{"findings": [{"rule_id": "...", "category": "...", "title": "...", '
        '"severity": "low|medium|high|critical", "file_path": "...", '
        '"line_start": 1, "line_end": 1, "code_snippet": "...", '
        '"evidence": "...", "impact": "...", "suggested_fix": "...", '
        '"acceptance_criteria": ["..."]}]}'
    )

    user_payload = {
        "repository": repo_name,
        "branch": branch_name,
        "repo_context": repo_context,
        "rules": llm_rules,
        "changes_or_code": minimized_context,
    }

    payload = {
        "model": model,
        "temperature": 0.1,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False)},
        ],
    }

    print("----------- init:mich -----------")
    print("context_text = changes_or_code len mich sin minimizar = ", len(context_text))
    print("context_text = changes_or_code len mich = ", minimized_chars)
    print("user_payload mich = ", json.dumps(user_payload, indent=2, ensure_ascii=False))
    print("payload.messages[0] mich = ", json.dumps(payload["messages"][0], indent=2, ensure_ascii=False))
    print("payload.messages[1] mich = ", json.dumps(payload["messages"][1], indent=2, ensure_ascii=False))
    print("payload messages len mich = ", len(json.dumps(payload["messages"][0], indent=2, ensure_ascii=False)) + len(json.dumps(payload["messages"][1], indent=2, ensure_ascii=False)))
    print("----------- end:mich -----------")
    
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    
    resp = requests.post(endpoint, headers=headers, json=payload, timeout=90)
    resp.raise_for_status()
    data = resp.json()

    raw_content = data["choices"][0]["message"]["content"]
    parsed = json.loads(raw_content)
    findings = parsed.get("findings") or []

    valid_rule_ids = {r["id"] for r in rules}
    valid_categories = {r["category"] for r in rules}

    validated: list[dict[str, Any]] = []
    for item in findings:
        rule_id = str(item.get("rule_id") or "").strip()
        category = str(item.get("category") or "").strip()
        if rule_id in valid_rule_ids and category in valid_categories:
            sev = str(item.get("severity") or "medium").strip().lower()
            if sev not in SEVERITY_RANK:
                sev = "medium"
            validated.append({**item, "rule_id": rule_id, "category": category, "severity": sev})
            
    return {
        "findings": validated,
        "llm_skipped": False,
        "llm_skip_reason": "",
        "minimized_chars": minimized_chars,
    }


def compute_fingerprint(repo_name: str, finding: dict[str, Any]) -> str:
    raw = "|".join([
        repo_name,
        str(finding.get("rule_id", "")),
        str(finding.get("category", "")),
        str(finding.get("file_path", "")).lstrip("./"),
        str(finding.get("line_start", "")),
        str(finding.get("title", "")).strip().lower(),
    ])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def should_create_jira_ticket(
    event_name: str,
    target_branch: str,
    main_branches: set[str],
    integration_branches: set[str],
    review_state: str,
    pr_merged: bool,
) -> tuple[bool, str]:
    if event_name == "schedule":
        if target_branch in main_branches:
            return True, f"Scan programado en rama definitiva '{target_branch}'."
        return False, f"Scan programado en rama '{target_branch}' no configurada como definitiva."

    if event_name == "pull_request" and target_branch in integration_branches and not pr_merged:
        return (
            False,
            f"PR hacia rama de integración '{target_branch}': no se crea ticket Jira ahora; "
            f"si se aprueba/mergea sin resolver, quedará cubierto al avanzar a rama definitiva.",
        )

    if target_branch in main_branches:
        if event_name == "pull_request_review" and review_state.lower() == "approved":
            return True, f"PR aprobado hacia rama principal '{target_branch}'."
        if event_name == "pull_request" and pr_merged:
            return True, f"PR mergeado hacia rama principal '{target_branch}'."

    return False, f"Evento '{event_name}' en rama '{target_branch}' no cumple criterio de creación en Jira."


def meets_min_severity(finding_severity: str, min_severity: str) -> bool:
    f_rank = SEVERITY_RANK.get(finding_severity.lower(), 1)
    m_rank = SEVERITY_RANK.get(min_severity.lower(), 2)
    return f_rank >= m_rank


def jira_issue_exists(
    jira_base_url: str,
    email: str,
    api_token: str,
    project_key: str,
    fingerprint: str,
) -> bool:
    jql = f'project = "{project_key}" AND statusCategory != Done AND text ~ "{fingerprint}"'
    params = {"jql": jql, "maxResults": 1, "fields": "key"}

    for path in ("/rest/api/3/search/jql", "/rest/api/3/search"):
        url = f"{jira_base_url.rstrip('/')}{path}"
        resp = requests.get(url, params=params, auth=(email, api_token), timeout=30)
        if resp.status_code == 404:
            continue
        resp.raise_for_status()
        return len(resp.json().get("issues", [])) > 0

    return False


def build_adf_description(
    repo_name: str,
    branch_name: str,
    finding: dict[str, Any],
    fingerprint: str,
) -> dict[str, Any]:
    criteria = finding.get("acceptance_criteria") or [
        "Corregir la deuda técnica descrita manteniendo la funcionalidad esperada."
    ]
    criteria_lines = "\n".join(f"- {c}" for c in criteria)

    details_text = (
        f"Repositorio: {repo_name}\n"
        f"Rama: {branch_name}\n"
        f"Regla: {finding.get('rule_id')} | Categoría: {finding.get('category')}\n"
        f"Severidad: {finding.get('severity')}\n"
        f"Ubicación: {finding.get('file_path')} (líneas {finding.get('line_start')} - {finding.get('line_end')})\n"
        f"Fingerprint: {fingerprint}\n\n"
        f"=== Evidencia descubierta por el Agente IA ===\n"
        f"{finding.get('evidence', '')}\n\n"
        f"=== Fragmento / Contexto ===\n"
        f"{finding.get('code_snippet', '')}\n\n"
        f"=== Impacto ===\n"
        f"{finding.get('impact', '')}\n\n"
        f"=== Propuesta de corrección ===\n"
        f"{finding.get('suggested_fix', '')}\n\n"
        f"=== Criterios de aceptación ===\n"
        f"{criteria_lines}\n\n"
        f"=== Asignación y resolución ===\n"
        f"- La asignación de este ticket la realiza siempre una persona (a GitHub Copilot o a una persona con acceso de escritura).\n"
        f"- Quien lo resuelva debe considerar todo el detalle técnico registrado en este ticket."
    )

    return {
        "type": "doc",
        "version": 1,
        "content": [
            {
                "type": "paragraph",
                "content": [{"type": "text", "text": details_text}],
            }
        ],
    }


def create_jira_ticket(
    jira_base_url: str,
    email: str,
    api_token: str,
    project_key: str,
    issue_type: str,
    repo_name: str,
    branch_name: str,
    finding: dict[str, Any],
    fingerprint: str,
) -> str:
    url = f"{jira_base_url.rstrip('/')}/rest/api/3/issue"
    summary = f"[Deuda Técnica][{finding.get('rule_id')}] {finding.get('title')} ({finding.get('file_path')})"[:250]

    payload = {
        "fields": {
            "project": {"key": project_key},
            "summary": summary,
            "issuetype": {"name": issue_type},
            "description": build_adf_description(repo_name, branch_name, finding, fingerprint),
            "labels": [
                "tech-debt",
                f"category-{finding.get('category', 'unknown')}",
                f"severity-{finding.get('severity', 'medium')}",
                "human-assignment-required",
            ],
        }
    }

    resp = requests.post(url, auth=(email, api_token), json=payload, timeout=30)
    resp.raise_for_status()
    return resp.json().get("key", "")

def main() -> int:
    org_rules_data = load_yaml_file(os.getenv("ORG_RULES_FILE"), required=True) or {}
    repo_rules_data = load_yaml_file(os.getenv("REPO_RULES_FILE"), required=False)

    cfg = get_evaluation_config(org_rules_data, repo_rules_data)
    merged_rules = load_merged_rules(org_rules_data, repo_rules_data)

    repo_name = os.getenv("REPO_NAME", "unknown/repo")
    target_branch = os.getenv("TARGET_BRANCH", "main")
    event_name = os.getenv("GITHUB_EVENT_NAME_OVERRIDE") or os.getenv("GITHUB_EVENT_NAME", "schedule")
    review_state = os.getenv("PR_REVIEW_STATE", "")
    pr_merged = os.getenv("PR_MERGED", "false").lower() == "true"

    main_branches = {
        b.strip() for b in os.getenv("MAIN_BRANCHES", "main,master").split(",") if b.strip()
    }
    integration_branches = {
        b.strip() for b in os.getenv("INTEGRATION_BRANCHES", "develop").split(",") if b.strip()
    }

    is_pr_event = event_name.startswith("pull_request")
    category_exclusions: dict[str, list[str]] = cfg.get("category_exclusions") or {}

    audit_category_raw = os.getenv("AUDIT_CATEGORY", "").strip().lower()
    audit_category = "" if audit_category_raw in {"", "all", "none"} else audit_category_raw

    if audit_category and audit_category not in cfg["allowed_categories"]:
        raise ValueError(
            f"AUDIT_CATEGORY inválido '{audit_category}'. "
            f"Permitidos: {sorted(cfg['allowed_categories'])}"
        )

    active_rules = (
        [r for r in merged_rules if r["category"] == audit_category]
        if (not is_pr_event and audit_category)
        else merged_rules
    )

    if is_pr_event:
        input_exclusions = cfg["global_exclusions"]
    elif audit_category:
        cat_globs = category_exclusions.get(audit_category, [])
        input_exclusions = list(dict.fromkeys(cfg["global_exclusions"] + cat_globs))
    else:
        active_categories = {r["category"] for r in active_rules}
        per_cat_sets = [
            set(category_exclusions.get(cat, []))
            for cat in active_categories
        ]
        common_category_exclusions = sorted(set.intersection(*per_cat_sets)) if per_cat_sets else []
        input_exclusions = list(
            dict.fromkeys(cfg["global_exclusions"] + common_category_exclusions)
        )

    max_content_chars = int(os.getenv("MAX_CONTENT_CHARS", "20000"))
    raw_content = read_target_content(os.getenv("TARGET_CONTENT_FILE"))
    content_text = filter_excluded_content(raw_content, input_exclusions)
    print("----------- init:mich -----------")
    print("filtered content_text before analyze_with_llm : ", content_text)
    print("----------- end:mich -----------")

    llm_result = analyze_with_llm(
        rules=active_rules,
        repo_context=cfg["repo_context"],
        context_text=content_text,
        repo_name=repo_name,
        branch_name=target_branch,
        is_audit=not is_pr_event,
        max_content_chars=max_content_chars,
    )
    raw_findings = llm_result["findings"]

    filtered_findings = [
        f for f in raw_findings
        if not is_excluded_path(
            str(f.get("file_path") or ""),
            cfg["global_exclusions"],
            category_exclusions=None if is_pr_event else category_exclusions,
            category=None if is_pr_event else str(f.get("category") or ""),
        )
    ]

    max_cap = cfg["max_findings_per_pr"] if is_pr_event else cfg["max_findings_per_audit_batch"]
    capped_findings = filtered_findings[:max_cap]

    create_ticket, reason = should_create_jira_ticket(
        event_name=event_name,
        target_branch=target_branch,
        main_branches=main_branches,
        integration_branches=integration_branches,
        review_state=review_state,
        pr_merged=pr_merged,
    )

    jira_base_url = os.getenv("JIRA_BASE_URL", "").strip()
    jira_email = os.getenv("JIRA_USER_EMAIL", "").strip()
    jira_token = os.getenv("JIRA_API_TOKEN", "").strip()
    jira_project = os.getenv("JIRA_PROJECT_KEY", "").strip()
    jira_issue_type = os.getenv("JIRA_ISSUE_TYPE", "Task").strip()
    dry_run = os.getenv("DRY_RUN", "false").lower() == "true"
    output_report_path = os.getenv("OUTPUT_REPORT_FILE", "tech-debt-report.json")

    enriched_findings: list[dict[str, Any]] = []
    created_keys: list[str] = []

    for finding in capped_findings:
        fp = compute_fingerprint(repo_name, finding)
        jira_key = None
        jira_action = "skipped_policy"

        if create_ticket:
            if not meets_min_severity(str(finding.get("severity") or "low"), cfg["min_severity_to_create_jira"]):
                jira_action = f"below_min_severity_{cfg['min_severity_to_create_jira']}"
            elif dry_run or not (jira_base_url and jira_email and jira_token and jira_project):
                jira_action = "would_create_dry_run_or_missing_jira_config"
            elif jira_issue_exists(jira_base_url, jira_email, jira_token, jira_project, fp):
                jira_action = "duplicate_open_issue"
            else:
                jira_key = create_jira_ticket(
                    jira_base_url=jira_base_url,
                    email=jira_email,
                    api_token=jira_token,
                    project_key=jira_project,
                    issue_type=jira_issue_type,
                    repo_name=repo_name,
                    branch_name=target_branch,
                    finding=finding,
                    fingerprint=fp,
                )
                jira_action = "created"
                if jira_key:
                    created_keys.append(jira_key)

        enriched_findings.append({
            **finding,
            "fingerprint": fp,
            "jira_action": jira_action,
            "jira_key": jira_key,
        })
    
    report = {
        "llm_skipped": llm_result["llm_skipped"],
        "llm_skip_reason": llm_result["llm_skip_reason"],
        "max_content_chars": max_content_chars,
        "filtered_content_chars": len(content_text),
        "minimized_content_chars": llm_result["minimized_chars"],
        "repository": repo_name,
        "branch": target_branch,
        "event": event_name,
        "audit_category": audit_category or "all",
        "policy_decision": {"create_ticket": create_ticket, "reason": reason},
        "total_raw_findings": len(raw_findings),
        "total_findings": len(enriched_findings),
        "created_jira_tickets": created_keys,
        "findings": enriched_findings,
        "active_rules": active_rules,
        "repo_context": cfg["repo_context"],
    }

    Path(output_report_path).write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0

if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"Error en detect_and_sync_jira.py: {exc}", file=sys.stderr)
        sys.exit(1)
