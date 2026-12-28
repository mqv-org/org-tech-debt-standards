import fnmatch
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any
from collections import Counter
import requests
import yaml
import copy

try:
    from context_minimizer import minimize_context_for_llm
except ImportError:
    from scripts.context_minimizer import minimize_context_for_llm
try:
    from token_calculator import estimate_tokens
except ImportError:
    from scripts.token_calculator import estimate_tokens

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
        if pat.endswith("/"):
            if normalized.startswith(pat):
                return True
            continue
        if pat.endswith("/**"):
            prefix = pat[:-3]
            if normalized == prefix or normalized.startswith(prefix + "/"):
                return True
        if fnmatch.fnmatch(normalized, pat):
            return True
        if pat.startswith("**/") and fnmatch.fnmatch(normalized, pat[3:]):
            return True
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
        print(f"filter_excluded_content: descartados {removed_blocks} bloques por exclusiones.")

    return filtered

def _parse_blocks(content_text: str) -> list[tuple[str, str]]:
    if not content_text.strip():
        return []

    if "\ndiff --git " in content_text or content_text.startswith("diff --git "):
        parts = [b for b in re.split(r"(?=^diff --git )", content_text, flags=re.MULTILINE) if b.strip()]
        return [(_extract_diff_path(b.splitlines()[0]), b) for b in parts]

    section_pattern = re.compile(
        r"(?=^(?:===|---)\s*FILE:\s*.+?(?:\s*(?:===|---))?\s*$)",
        re.MULTILINE,
    )
    if section_pattern.search(content_text):
        blocks: list[tuple[str, str]] = []
        for sec in section_pattern.split(content_text):
            if not sec.strip():
                continue
            first_line = sec.splitlines()[0]
            m = re.match(r"^(?:===|---)\s*FILE:\s*(.+?)\s*(?:===|---)?$", first_line)
            path = m.group(1).strip() if m else ""
            blocks.append((path, sec))
        return blocks

    return [("", content_text)]


def _guess_main_counterpart(test_path: str, main_paths: set[str]) -> str | None:
    norm = test_path.replace("\\", "/")
    if "/src/test/java/" not in norm or not norm.endswith(".java"):
        return None
    base = norm.replace("/src/test/java/", "/src/main/java/", 1)
    stem_dir, filename = base.rsplit("/", 1)
    stem = filename[:-5]
    candidates = [stem]
    for suffix in ("Tests", "Test", "IT", "Spec"):
        if stem.endswith(suffix):
            candidates.append(stem[: -len(suffix)])
    for cand in candidates:
        candidate_path = f"{stem_dir}/{cand}.java"
        if candidate_path in main_paths:
            return candidate_path
    return None


def build_audit_batches(
    content_text: str,
    max_chars: int,
    is_audit: bool,
    pair_tests_with_main: bool,
) -> tuple[list[str], list[dict[str, Any]]]:
    blocks = _parse_blocks(content_text)
    if not blocks:
        return [], []

    minimized_by_path: dict[str, str] = {}
    ordered_entries: list[tuple[str, str]] = []

    for path, raw_block in blocks:
        norm_path = path.lstrip("./").replace("\\", "/")
        mini = minimize_context_for_llm(raw_block, is_audit=is_audit)
        if not mini.strip():
            continue
        key = norm_path or f"__anon_{len(ordered_entries)}"
        minimized_by_path[key] = mini
        ordered_entries.append((key, mini))

    units: list[tuple[list[str], str]] = []
    if is_audit and pair_tests_with_main:
        main_paths = {k for k, _ in ordered_entries if "/src/main/java/" in k}
        paired_mains: set[str] = set()
        test_units: list[tuple[list[str], str]] = []
        standalone_mains: list[tuple[list[str], str]] = []
        others: list[tuple[list[str], str]] = []

        for key, mini in ordered_entries:
            if "/src/test/java/" in key:
                counterpart = _guess_main_counterpart(key, main_paths)
                if counterpart and counterpart in minimized_by_path:
                    paired_mains.add(counterpart)
                    test_units.append(([key, counterpart], f"{mini}\n\n{minimized_by_path[counterpart]}"))
                else:
                    test_units.append(([key], mini))
            elif "/src/main/java/" in key:
                standalone_mains.append((key, mini))
            else:
                others.append(([key], mini))

        units.extend(test_units)
        for key, mini in standalone_mains:
            if key not in paired_mains:
                units.append(([key], mini))
        units.extend(others)
    else:
        units = [([key], mini) for key, mini in ordered_entries]

    batches: list[str] = []
    skipped_blocks: list[dict[str, Any]] = []
    current_texts: list[str] = []
    current_len = 0

    for paths_in_unit, unit_text in units:
        unit_len = len(unit_text)
        if unit_len > max_chars:
            skipped_blocks.append({
                "files": paths_in_unit,
                "chars": unit_len,
                "reason": f"unit_exceeds_max_content_chars ({unit_len} > {max_chars})",
            })
            continue

        sep = 2 if current_texts else 0
        if current_len + sep + unit_len > max_chars:
            batches.append("\n\n".join(current_texts))
            current_texts = [unit_text]
            current_len = unit_len
        else:
            current_texts.append(unit_text)
            current_len += sep + unit_len

    if current_texts:
        batches.append("\n\n".join(current_texts))
    print("skipped_blocks = ", skipped_blocks)
    return batches, skipped_blocks

def _post_openrouter_with_retry(
    endpoint: str,
    headers: dict[str, str],
    payload: dict[str, Any],
    max_retries: int = 3,
) -> dict[str, Any]:
    backoff = 10.0
    current_payload = copy.deepcopy(payload)

    for attempt in range(1, max_retries + 1):
        resp = requests.post(
            endpoint, headers=headers, json=current_payload, timeout=90
        )

        # 1. Manejo de Rate Limit (429) o saturación/caída temporal de sub-proveedor (502/503/504)
        if resp.status_code in {429, 502, 503, 504} and attempt < max_retries:
            retry_after = resp.headers.get("Retry-After")
            wait_s = (
                float(retry_after)
                if retry_after and retry_after.replace(".", "", 1).isdigit()
                else backoff
            )
            print(
                f"OpenRouter {resp.status_code}: reintentando en {wait_s}s "
                f"(intento {attempt}/{max_retries})."
            )
            time.sleep(wait_s)
            backoff *= 1.5
            continue

        # 2. Manejo de HTTP 400 (fallos de formato JSON)
        if resp.status_code == 400 and attempt < max_retries:
            try:
                error_data = resp.json().get("error", {})
                error_code = str(error_data.get("code") or "")
                error_msg = str(error_data.get("message") or "").lower()
            except ValueError:
                error_code = ""
                error_msg = ""

            if error_code == "json_validate_failed" or "json" in error_msg:
                base_temp = float(current_payload.get("temperature", 0.0))
                new_temp = min(round(base_temp + 0.15, 2), 1.0)
                current_payload["temperature"] = new_temp

                print(
                    f"OpenRouter 400 (error JSON): reintentando en 2s con "
                    f"temperature={new_temp} (intento {attempt}/{max_retries})."
                )
                time.sleep(2.0)
                continue

        # 3. Registro de otros errores HTTP >= 400 (ej. 401 clave inválida, 402 sin créditos, 404 sin proveedor ZDR)
        if resp.status_code >= 400:
            try:
                err_detail = resp.json().get("error", {})
            except ValueError:
                err_detail = resp.text[:1000]
            print(f"OpenRouter HTTP {resp.status_code} en {endpoint}: {err_detail}")

        resp.raise_for_status()
        data = resp.json()

        # OpenRouter puede devolver HTTP 200 con bloque "error" si falla el proveedor en el enrutamiento
        if "error" in data and not data.get("choices"):
            if attempt < max_retries:
                print(
                    f"OpenRouter error interno en cuerpo 200: {data['error']}. "
                    f"Reintentando en {backoff}s (intento {attempt}/{max_retries})."
                )
                time.sleep(backoff)
                backoff *= 1.5
                continue
            raise RuntimeError(f"Error de OpenRouter: {data['error']}")

        return data

    raise RuntimeError("No se obtuvo respuesta válida de OpenRouter tras reintentos.")

def analyze_with_llm(
    rules: list[dict[str, Any]],
    repo_context: dict[str, Any],
    context_text: str,
    repo_name: str,
    branch_name: str,
    is_audit: bool = False,
    max_content_chars: int | None = None,
    max_input_tokens: int | None = None,
    skip_if_exceeds: bool = False,
) -> dict[str, Any]:
    minimized_context = minimize_context_for_llm(context_text, is_audit=is_audit)
    minimized_chars = len(minimized_context)

    print("init:mich")
    print("original chars len = ", len(context_text))
    print("minimized_chars len = ", minimized_chars)
    print("end:mich")

    if not minimized_context.strip():
        return {
            "findings": [],
            "llm_skipped": True,
            "llm_skip_reason": "empty_minimized_content",
            "minimized_chars": 0,
        }

    if skip_if_exceeds and max_content_chars is not None and minimized_chars > max_content_chars:
        reason = f"exceeded_max_content_chars ({minimized_chars} > {max_content_chars})"
        return {
            "findings": [],
            "llm_skipped": True,
            "llm_skip_reason": reason,
            "minimized_chars": minimized_chars,
        }

    api_key = os.getenv("LLM_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("Falta LLM_API_KEY en el entorno.")

    base_url = os.getenv("LLM_BASE_URL", "https://openrouter.ai").rstrip("/")
    model = os.getenv("LLM_MODEL", "openai/gpt-oss-120b")
    endpoint = f"{base_url}/chat/completions"

    # Lista blanca de proveedores permitidos (configurable vía env o valores por defecto)
    default_providers = "DeepInfra,NEAR AI,CoreWeave,Crusoe,Google Vertex"
    allowed_providers = [
        p.strip()
        for p in os.getenv("OPENROUTER_ALLOWED_PROVIDERS", default_providers).split(",")
        if p.strip()
    ]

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
        "(3) calcula 'line_start' y 'line_end' siempre usando la numeración del lado nuevo ('+' / archivo resultante); "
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
        "provider": {
            "only": allowed_providers,
            "sort": "price",
            "allow_fallbacks": True,
            "zdr": True,
            "data_collection": "deny",
        },
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False)},
        ],
    }

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "HTTP-Referer": os.getenv("OPENROUTER_SITE_URL", "https://github.com"),
        "X-Title": os.getenv("OPENROUTER_APP_NAME", "TechDebtDetector"),
    }

    estimated_tokens = estimate_tokens(payload["messages"])

    print("----------- init:mich -----------")
    print(
        "payload messages final char len mich = ",
        len(json.dumps(payload["messages"][0], ensure_ascii=False))
        + len(json.dumps(payload["messages"][1], ensure_ascii=False)),
    )
    print("estimated_tokens = ", estimated_tokens)
    print("----------- end:mich -----------")

    if max_input_tokens is not None and estimated_tokens > max_input_tokens:
        reason = f"exceeded_llm_max_input_tokens ({estimated_tokens} > {max_input_tokens})"
        print(f"LLM omitido: {reason}.")
        return {
            "findings": [],
            "llm_skipped": True,
            "llm_skip_reason": reason,
            "minimized_chars": minimized_chars,
            "estimated_tokens": estimated_tokens,
        }

    data = _post_openrouter_with_retry(endpoint, headers, payload)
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
        "estimated_tokens": estimated_tokens,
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

def filter_and_cap_findings(
    raw_findings: list[dict[str, Any]],
    repo_name: str,
    global_exclusions: list[str],
    category_exclusions: dict[str, list[str]] | None,
    is_pr_event: bool,
    max_cap: int,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    discarded: list[dict[str, Any]] = []
    cat_ex_map = None if is_pr_event else category_exclusions

    # 1. Exclusiones de ruta (globales y por categoría en audit)
    filtered: list[dict[str, Any]] = []
    for finding in raw_findings:
        file_path = str(finding.get("file_path") or "")
        category = str(finding.get("category") or "")
        cat_arg = None if is_pr_event else category

        if is_excluded_path(
            file_path,
            global_exclusions,
            category_exclusions=cat_ex_map,
            category=cat_arg,
        ):
            scope = "global_exclusions"
            if cat_arg and is_excluded_path(
                file_path,
                [],
                category_exclusions=category_exclusions,
                category=cat_arg,
            ):
                scope = f"category_exclusions.{cat_arg}"
            discarded.append({
                "stage": "path_exclusion",
                "reason": f"excluded_by_{scope}",
                "fingerprint": compute_fingerprint(repo_name, finding),
                "finding": finding,
            })
            continue
        filtered.append(finding)

    # 2. Deduplicación por fingerprint
    deduped: list[dict[str, Any]] = []
    seen_fps: dict[str, int] = {}
    for finding in filtered:
        fp = compute_fingerprint(repo_name, finding)
        if fp in seen_fps:
            discarded.append({
                "stage": "deduplication",
                "reason": f"duplicate_fingerprint (first_seen_index={seen_fps[fp]})",
                "fingerprint": fp,
                "finding": finding,
            })
            continue
        seen_fps[fp] = len(deduped)
        deduped.append(finding)

    # 3. Tope máximo por PR o lote de auditoría
    capped = deduped[:max_cap]
    for finding in deduped[max_cap:]:
        discarded.append({
            "stage": "cap_limit",
            "reason": f"exceeded_max_findings_cap ({max_cap})",
            "fingerprint": compute_fingerprint(repo_name, finding),
            "finding": finding,
        })

    return capped, discarded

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

    main_branches = {b.strip() for b in os.getenv("MAIN_BRANCHES", "main,master").split(",") if b.strip()}
    integration_branches = {b.strip() for b in os.getenv("INTEGRATION_BRANCHES", "develop").split(",") if b.strip()}

    is_pr_event = event_name.startswith("pull_request")
    is_audit = not is_pr_event
    category_exclusions: dict[str, list[str]] = cfg.get("category_exclusions") or {}

    audit_category_raw = os.getenv("AUDIT_CATEGORY", "").strip().lower()
    audit_category = "" if audit_category_raw in {"", "all", "none"} else audit_category_raw

    if audit_category and audit_category not in cfg["allowed_categories"]:
        raise ValueError(
            f"AUDIT_CATEGORY inválido '{audit_category}'. Permitidos: {sorted(cfg['allowed_categories'])}"
        )

    active_rules = (
        [r for r in merged_rules if r["category"] == audit_category]
        if (is_audit and audit_category)
        else merged_rules
    )

    if is_pr_event:
        input_exclusions = cfg["global_exclusions"]
    elif audit_category:
        cat_globs = category_exclusions.get(audit_category, [])
        input_exclusions = list(dict.fromkeys(cfg["global_exclusions"] + cat_globs))
    else:
        active_categories = {r["category"] for r in active_rules}
        per_cat_sets = [set(category_exclusions.get(cat, [])) for cat in active_categories]
        common_category_exclusions = sorted(set.intersection(*per_cat_sets)) if per_cat_sets else []
        input_exclusions = list(dict.fromkeys(cfg["global_exclusions"] + common_category_exclusions))

    max_content_chars = int(os.getenv("MAX_CONTENT_CHARS", "20000"))
    max_input_tokens = int(os.getenv("LLM_MAX_INPUT_TOKENS", "5000"))
    batch_sleep_seconds = float(os.getenv("LLM_BATCH_SLEEP_SECONDS", "61"))
    max_audit_batches = int(os.getenv("LLM_BATCH_MAX_AUDIT", "0"))
    skip_if_exceeds_pr = os.getenv("SKIP_LLM_IF_EXCEEDS_PR", "true").lower() == "true"

    raw_content = read_target_content(os.getenv("TARGET_CONTENT_FILE"))
    content_text = filter_excluded_content(raw_content, input_exclusions)

    pair_tests = is_audit and (
        audit_category == "test_quality_and_edge_cases"
        or any(r["category"] == "test_quality_and_edge_cases" for r in active_rules)
    )
    batches, skipped_blocks = build_audit_batches(
        content_text=content_text,
        max_chars=max_content_chars,
        is_audit=is_audit,
        pair_tests_with_main=pair_tests,
    )

    deferred_batches_count = 0
    if is_audit and max_audit_batches > 0 and len(batches) > max_audit_batches:
        deferred_batches_count = len(batches) - max_audit_batches
        batches = batches[:max_audit_batches]

    all_raw_findings: list[dict[str, Any]] = []
    batch_stats: list[dict[str, Any]] = []

    if not batches:
        batch_stats.append({
            "batch_index": 0,
            "minimized_chars": 0,
            "estimated_tokens": 0,
            "llm_skipped": True,
            "llm_skip_reason": "empty_content_after_exclusions",
            "findings_count": 0,
        })
    else:
        for idx, batch_text in enumerate(batches, start=1):
            if idx > 1 and batch_sleep_seconds > 0:
                time.sleep(batch_sleep_seconds)
                
            print("init:mich")    
            print("batch_text length ", idx, " = ", len(batch_text), " Contenido minimizado = ")
            print(batch_text)
            print("end:mich")

            llm_result = analyze_with_llm(
                rules=active_rules,
                repo_context=cfg["repo_context"],
                context_text=batch_text,
                repo_name=repo_name,
                branch_name=target_branch,
                is_audit=is_audit,
                max_content_chars=max_content_chars,
                max_input_tokens=max_input_tokens,
                skip_if_exceeds=(is_pr_event and skip_if_exceeds_pr),
            )
            batch_findings = llm_result["findings"]
            all_raw_findings.extend(batch_findings)
            batch_stats.append({
                "batch_index": idx,
                "minimized_chars": llm_result["minimized_chars"],
                "estimated_tokens": llm_result.get("estimated_tokens", 0),
                "llm_skipped": llm_result["llm_skipped"],
                "llm_skip_reason": llm_result["llm_skip_reason"],
                "findings_count": len(batch_findings),
            })
            
    estimated_tokens_total = sum(int(b.get("estimated_tokens") or 0) for b in batch_stats)
    skipped_batches_count = sum(1 for b in batch_stats if b.get("llm_skipped"))

    max_cap = cfg["max_findings_per_pr"] if is_pr_event else cfg["max_findings_per_audit_batch"]
    capped_findings, discarded_findings = filter_and_cap_findings(
        raw_findings=all_raw_findings,
        repo_name=repo_name,
        global_exclusions=cfg["global_exclusions"],
        category_exclusions=category_exclusions,
        is_pr_event=is_pr_event,
        max_cap=max_cap,
    )
    
    print("findings : capped_findings mich = ", capped_findings);
    print("findings : discarded_findings mich = ", discarded_findings); 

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
    
    discarded_by_stage = dict(Counter(d["stage"] for d in discarded_findings))
    
    report = {
        "repository": repo_name,
        "branch": target_branch,
        "event": event_name,
        "audit_category": audit_category or "all",
        "policy_decision": {"create_ticket": create_ticket, "reason": reason},
        "max_content_chars": max_content_chars,
        "max_input_tokens":max_input_tokens,
        "filtered_content_chars length (no minimize) ": len(content_text),
        "batch_summary": {
            "batches_executed": len(batches),
            "skipped_batches_count": skipped_batches_count,
            "deferred_batches_count": deferred_batches_count,
            "estimated_tokens_total": estimated_tokens_total,
            "skipped_oversized_units": skipped_blocks,
            "batches": batch_stats,
        },
        "total_raw_findings": len(all_raw_findings),
        "total_discarded_findings": len(discarded_findings),
        "discarded_by_stage": discarded_by_stage,
        "total_findings": len(enriched_findings),
        "created_jira_tickets": created_keys,
        "findings": enriched_findings,
        "discarded_findings": discarded_findings,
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
