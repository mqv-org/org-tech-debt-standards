import argparse
import hashlib
import json
import os
import subprocess
from pathlib import Path
from typing import Any

import requests
from requests.auth import HTTPBasicAuth

DEFAULT_LLM_API_URL = "https://api.groq.com/openai/v1/chat/completions"
DEFAULT_LLM_MODEL = "openai/gpt-oss-120b"


def _get_env_or_default(var_name: str, default: str) -> str:
    value = os.environ.get(var_name)
    if value is None or not value.strip():
        return default
    return value.strip()


def load_json_file(path_str: str) -> dict[str, Any]:
    path = Path(path_str)
    with path.open("r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError(f"El archivo {path_str} no contiene un objeto JSON válido.")
    return data


def is_excluded(file_path: str, global_exclusions: list[str]) -> bool:
    normalized = file_path.replace("\\", "/").lstrip("./")
    for pattern in global_exclusions:
        clean_pattern = pattern.replace("\\", "/").strip("/")
        if not clean_pattern:
            continue
        if clean_pattern.endswith("/**"):
            prefix = clean_pattern[:-3]
            if normalized == prefix or normalized.startswith(f"{prefix}/"):
                return True
        elif clean_pattern.startswith("*."):
            if normalized.endswith(clean_pattern[1:]):
                return True
        elif normalized == clean_pattern or normalized.startswith(f"{clean_pattern}/"):
            return True
    return False


def collect_pr_payload(base_ref: str, global_exclusions: list[str], max_chars: int = 60000) -> str:
    names_cmd = ["git", "diff", "--name-only", f"{base_ref}...HEAD"]
    changed_files = subprocess.check_output(names_cmd, text=True).splitlines()

    included_files = [
        f.strip() for f in changed_files if f.strip() and not is_excluded(f.strip(), global_exclusions)
    ]
    if not included_files:
        return ""

    diff_cmd = ["git", "diff", f"{base_ref}...HEAD", "--", *included_files]
    diff_text = subprocess.check_output(diff_cmd, text=True)
    return diff_text[:max_chars]


def collect_audit_payload(
    audit_path: str,
    max_files: int,
    global_exclusions: list[str],
    max_chars: int = 60000,
) -> str:
    root = Path(audit_path)
    if not root.exists():
        return ""

    chunks: list[str] = []
    file_count = 0
    total_chars = 0

    candidates = [root] if root.is_file() else sorted(root.rglob("*"))
    for candidate in candidates:
        if not candidate.is_file():
            continue
        rel_path = candidate.as_posix().lstrip("./")
        if is_excluded(rel_path, global_exclusions):
            continue
        if candidate.suffix.lower() not in {".java", ".xml", ".properties", ".yml", ".yaml"}:
            continue

        try:
            content = candidate.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        snippet = f"=== FILE: {rel_path} ===\n{content}\n"
        if total_chars + len(snippet) > max_chars:
            remaining = max_chars - total_chars
            if remaining > 200:
                chunks.append(snippet[:remaining])
            break

        chunks.append(snippet)
        total_chars += len(snippet)
        file_count += 1
        if file_count >= max_files:
            break

    return "\n".join(chunks)


def call_llm_detector(effective_rules: dict, target_payload: str, mode: str) -> list[dict]:
    api_key = os.environ["LLM_API_KEY"].strip()
    api_url = _get_env_or_default("LLM_API_URL", DEFAULT_LLM_API_URL)
    model = _get_env_or_default("LLM_MODEL", DEFAULT_LLM_MODEL)

    allowed_cats = effective_rules.get("allowed_categories", [])
    repo_ctx = effective_rules.get("repo_context", {})
    rules = effective_rules.get("rules", [])
    defaults = effective_rules.get("evaluation_defaults", {})
    max_findings = defaults.get(
        "max_findings_per_pr" if mode == "pr" else "max_findings_per_audit_batch",
        10,
    )

    system_prompt = (
        "Eres un revisor técnico especializado en detectar deuda técnica.\n"
        f"Solo puedes clasificar hallazgos en estas categorías: {json.dumps(allowed_cats)}.\n"
        f"Contexto del repositorio: {json.dumps(repo_ctx, ensure_ascii=False)}.\n"
        f"Máximo de hallazgos a devolver: {max_findings}.\n"
        "Evalúa únicamente las reglas efectivas proporcionadas y responde ÚNICAMENTE con un JSON válido "
        "con la clave 'findings': "
        "[{'rule_id': str, 'category': str, 'file_path': str, 'line_start': int, 'line_end': int, "
        "'severity': 'low'|'medium'|'high'|'critical', 'complexity': 'low'|'medium'|'high', "
        "'title': str, 'evidence': str, 'impact': str, 'remediation': str}].\n"
        "Reglas efectivas:\n" + json.dumps(rules, ensure_ascii=False)
    )

    resp = requests.post(
        api_url,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        json={
            "model": model,
            "temperature": 0.1,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {
                    "role": "user",
                    "content": f"Modo: {mode}\nContenido a analizar:\n{target_payload[:60000]}",
                },
            ],
        },
        timeout=90,
    )
    resp.raise_for_status()

    content = resp.json()["choices"][0]["message"]["content"]
    parsed = json.loads(content)
    findings = parsed.get("findings", [])
    if not isinstance(findings, list):
        raise ValueError("La respuesta del modelo no contiene una lista válida en 'findings'.")

    return [f for f in findings if isinstance(f, dict) and f.get("category") in allowed_cats]


def build_fingerprint(repo_name: str, finding: dict[str, Any]) -> str:
    file_path = str(finding.get("file_path", "")).replace("\\", "/").strip()
    rule_id = str(finding.get("rule_id", "")).strip()
    category = str(finding.get("category", "")).strip()
    title = str(finding.get("title", "")).strip().lower()
    raw = f"{repo_name}|{file_path}|{rule_id}|{category}|{title}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def jira_issue_exists(
    jira_base_url: str,
    auth: HTTPBasicAuth,
    project_key: str,
    fingerprint: str,
) -> bool:
    jql = f'project = "{project_key}" AND summary ~ "{fingerprint}"'
    resp = requests.get(
        f"{jira_base_url.rstrip('/')}/rest/api/3/search/jql",
        params={"jql": jql, "maxResults": 1, "fields": "key,summary"},
        auth=auth,
        headers={"Accept": "application/json"},
        timeout=30,
    )
    resp.raise_for_status()
    issues = resp.json().get("issues", [])
    return len(issues) > 0


def build_adf_description(repo_name: str, mode: str, fingerprint: str, finding: dict[str, Any]) -> dict[str, Any]:
    lines = [
        f"Repositorio: {repo_name} | Modo: {mode} | Fingerprint: {fingerprint}",
        f"Regla: {finding.get('rule_id', 'N/A')} | Categoría: {finding.get('category', 'N/A')}",
        f"Severidad: {finding.get('severity', 'medium')} | Complejidad: {finding.get('complexity', 'medium')}",
        f"Ubicación: {finding.get('file_path', 'N/A')} (líneas {finding.get('line_start', 0)}-{finding.get('line_end', 0)})",
        f"Evidencia: {finding.get('evidence', '')}",
        f"Impacto: {finding.get('impact', '')}",
        f"Remediación sugerida: {finding.get('remediation', '')}",
    ]
    paragraphs = [
        {
            "type": "paragraph",
            "content": [{"type": "text", "text": line}],
        }
        for line in lines
    ]
    return {
        "type": "doc",
        "version": 1,
        "content": paragraphs,
    }


def create_jira_issue(
    jira_base_url: str,
    auth: HTTPBasicAuth,
    project_key: str,
    repo_name: str,
    mode: str,
    fingerprint: str,
    finding: dict[str, Any],
) -> str:
    short_title = str(finding.get("title", "Hallazgo de deuda técnica")).strip()[:160]
    summary = f"[{fingerprint}] {short_title}"
    severity = str(finding.get("severity", "medium")).lower()
    priority_map = {
        "critical": "Highest",
        "high": "High",
        "medium": "Medium",
        "low": "Low",
    }

    payload = {
        "fields": {
            "project": {"key": project_key},
            "issuetype": {"name": "Task"},
            "summary": summary[:255],
            "description": build_adf_description(repo_name, mode, fingerprint, finding),
            "priority": {"name": priority_map.get(severity, "Medium")},
            "labels": [
                "tech-debt",
                f"mode-{mode}",
                f"cat-{str(finding.get('category', 'general')).lower().replace('_', '-')}",
            ],
        }
    }

    resp = requests.post(
        f"{jira_base_url.rstrip('/')}/rest/api/3/issue",
        auth=auth,
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
        },
        json=payload,
        timeout=30,
    )
    resp.raise_for_status()
    return str(resp.json().get("key", ""))


def sync_findings_to_jira(repo_name: str, mode: str, findings: list[dict[str, Any]]) -> None:
    jira_base_url = os.environ["JIRA_BASE_URL"].strip()
    jira_email = os.environ["JIRA_USER_EMAIL"].strip()
    jira_token = os.environ["JIRA_API_TOKEN"].strip()
    project_key = os.environ["JIRA_PROJECT_KEY"].strip()

    auth = HTTPBasicAuth(jira_email, jira_token)
    created = 0
    skipped = 0

    for finding in findings:
        fingerprint = build_fingerprint(repo_name, finding)
        if jira_issue_exists(jira_base_url, auth, project_key, fingerprint):
            skipped += 1
            print(f"[SKIP] Duplicado omitido en Jira (fingerprint={fingerprint})")
            continue

        issue_key = create_jira_issue(
            jira_base_url=jira_base_url,
            auth=auth,
            project_key=project_key,
            repo_name=repo_name,
            mode=mode,
            fingerprint=fingerprint,
            finding=finding,
        )
        created += 1
        print(f"[CREATE] Issue {issue_key} creado en Jira (fingerprint={fingerprint})")

    print(f"Resumen Jira: {created} creados, {skipped} omitidos por duplicado.")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Detecta deuda técnica y sincroniza con Jira Cloud Free.")
    parser.add_argument("--mode", choices=["pr", "audit"], required=True)
    parser.add_argument("--effective-rules", required=True)
    parser.add_argument("--base-ref", default="origin/main")
    parser.add_argument("--audit-path", default="src/main/java")
    parser.add_argument("--max-files", type=int, default=15)
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    effective_rules = load_json_file(args.effective_rules)
    global_exclusions = effective_rules.get("global_exclusions", [])
    repo_name = os.environ.get("GITHUB_REPOSITORY", "unknown-repo")

    if args.mode == "pr":
        payload = collect_pr_payload(args.base_ref, global_exclusions)
    else:
        payload = collect_audit_payload(args.audit_path, args.max_files, global_exclusions)

    if not payload.strip():
        print("Sin contenido relevante para analizar tras aplicar exclusiones. Nada que sincronizar.")
        return

    findings = call_llm_detector(effective_rules, payload, args.mode)
    print(f"Hallazgos válidos detectados: {len(findings)}")
    sync_findings_to_jira(repo_name=repo_name, mode=args.mode, findings=findings)


if __name__ == "__main__":
    main()
