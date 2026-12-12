import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
import requests


def run_cmd(args: list[str]) -> str:
    res = subprocess.run(args, capture_output=True, text=True, check=True)
    return res.stdout


def get_pr_diff(base_ref: str, exclusions: list[str]) -> str:
    # Obtiene el diff entre la rama base y HEAD
    diff = run_cmd(["git", "diff", f"{base_ref}...HEAD"])
    if not diff.strip():
        return ""
    # Filtrado básico por bloques diff --git a/... b/...
    kept_chunks = []
    current_file = None
    current_chunk = []
    for line in diff.splitlines(keepends=True):
        if line.startswith("diff --git "):
            if current_file and not is_excluded(current_file, exclusions):
                kept_chunks.append("".join(current_chunk))
            parts = line.strip().split(" ")
            current_file = parts[2][2:] if len(parts) >= 3 and parts[2].startswith("a/") else None
            current_chunk = [line]
        else:
            current_chunk.append(line)
    if current_file and not is_excluded(current_file, exclusions):
        kept_chunks.append("".join(current_chunk))
    return "".join(kept_chunks)


def is_excluded(file_path: str, exclusions: list[str]) -> bool:
    norm = file_path.replace("\\", "/")
    for pat in exclusions:
        # Conversión simple de glob a regex para exclusiones habituales
        clean = pat.strip("/")
        regex = "^" + re.escape(clean).replace(r"\*\*/", "(?:.+/)?").replace(r"\*\*", ".*").replace(r"\*", "[^/]*") + "$"
        if re.match(regex, norm):
            return True
    return False


def compute_fingerprint(repo: str, finding: dict) -> str:
    line_bucket = int(finding.get("line_start") or 0) // 10
    norm_title = re.sub(r"\s+", " ", str(finding.get("title", "")).strip().lower())
    raw = f"{repo}|{finding.get('rule_id')}|{finding.get('file_path')}|{line_bucket}|{norm_title}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def call_llm_detector(effective_rules: dict, target_payload: str, mode: str) -> list[dict]:
    api_key = os.environ["LLM_API_KEY"]
    model = os.environ.get("LLM_MODEL", "gpt-4o-mini")

    allowed_cats = effective_rules.get("allowed_categories", [])
    repo_ctx = effective_rules.get("repo_context", {})
    rules = effective_rules.get("rules", [])
    defaults = effective_rules.get("evaluation_defaults", {})
    max_findings = defaults.get("max_findings_per_pr" if mode == "pr" else "max_findings_per_audit_batch", 10)

    system_prompt = (
        "Eres un revisor técnico especializado en detectar deuda técnica.\n"
        f"Solo puedes clasificar hallazgos en estas categorías: {json.dumps(allowed_cats)}.\n"
        f"Contexto del repositorio: {json.dumps(repo_ctx, ensure_ascii=False)}.\n"
        f"Máximo de hallazgos a devolver: {max_findings}.\n"
        "Responde ÚNICAMENTE con un JSON válido con la clave 'findings': "
        "[{'rule_id': str, 'category': str, 'file_path': str, 'line_start': int, 'line_end': int, "
        "'severity': 'low'|'medium'|'high'|'critical', 'complexity': 'low'|'medium'|'high', "
        "'title': str, 'evidence': str, 'impact': str, 'remediation': str}].\n"
        "Reglas efectivas:\n" + json.dumps(rules, ensure_ascii=False)
    )

    # Ejemplo genérico compatible con API tipo Chat Completions; ajústalo a tu proveedor
    resp = requests.post(
        os.environ.get("LLM_API_URL", "https://api.openai.com/v1/chat/completions"),
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
        json={
            "model": model,
            "temperature": 0.1,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": f"Modo: {mode}\nContenido a analizar:\n{target_payload[:60000]}"},
            ],
        },
        timeout=90,
    )
    resp.raise_for_status()
    content = resp.json()["choices"][0]["message"]["content"]
    parsed = json.loads(content)
    findings = parsed.get("findings", [])
    return [f for f in findings if f.get("category") in allowed_cats]


def jira_request(method: str, path: str, payload: dict | None = None) -> dict:
    base_url = os.environ["JIRA_BASE_URL"].rstrip("/")
    email = os.environ["JIRA_USER_EMAIL"]
    token = os.environ["JIRA_API_TOKEN"]
    url = f"{base_url}{path}"
    resp = requests.request(
        method=method,
        url=url,
        auth=(email, token),
        headers={"Accept": "application/json", "Content-Type": "application/json"},
        json=payload,
        timeout=30,
    )
    resp.raise_for_status()
    return resp.json() if resp.text else {}


def find_open_jira_issue(project_key: str, fingerprint: str) -> str | None:
    # Busca issues no cerrados que contengan el fingerprint en el texto
    jql = f'project = "{project_key}" AND statusCategory != Done AND text ~ "{fingerprint}"'
    data = jira_request("POST", "/rest/api/3/search/jql", {"jql": jql, "maxResults": 1, "fields": ["key"]})
    issues = data.get("issues") or []
    return issues[0]["key"] if issues else None


def comment_jira_issue(issue_key: str, finding: dict, fp: str, source_ref: str) -> None:
    body = {
        "body": {
            "type": "doc",
            "version": 1,
            "content": [
                {
                    "type": "paragraph",
                    "content": [
                        {
                            "type": "text",
                            "text": (
                                f"Nueva detección en {source_ref} (fingerprint {fp}) para "
                                f"{finding.get('file_path')}:{finding.get('line_start')}. "
                                f"Evidencia: {finding.get('evidence')}"
                            ),
                        }
                    ],
                }
            ],
        }
    }
    jira_request("POST", f"/rest/api/3/issue/{issue_key}/comment", body)


def create_jira_issue(project_key: str, repo: str, finding: dict, fp: str, source_ref: str) -> str:
    cat = finding["category"]
    sev = finding.get("severity", "medium")
    comp = finding.get("complexity", "medium")
    summary = f"[TD][{cat}] {finding.get('title')} ({finding.get('file_path')}:{finding.get('line_start')})"[:250]

    details_text = (
        f"Repositorio: {repo}\n"
        f"Origen: {source_ref}\n"
        f"Categoría: {cat}\n"
        f"Regla: {finding.get('rule_id')}\n"
        f"Severidad: {sev} | Complejidad estimada: {comp}\n"
        f"Archivo y líneas: {finding.get('file_path')}:{finding.get('line_start')}-{finding.get('line_end')}\n\n"
        f"Evidencia:\n{finding.get('evidence')}\n\n"
        f"Impacto:\n{finding.get('impact')}\n\n"
        f"Remediación sugerida:\n{finding.get('remediation')}\n\n"
        f"TD_FINGERPRINT: {fp}"
    )

    payload = {
        "fields": {
            "project": {"key": project_key},
            "summary": summary,
            "issuetype": {"name": "Task"},
            "labels": ["tech-debt", cat, f"rule-{finding.get('rule_id')}", f"complexity-{comp}"],
            "description": {
                "type": "doc",
                "version": 1,
                "content": [
                    {
                        "type": "paragraph",
                        "content": [{"type": "text", "text": details_text}],
                    }
                ],
            },
        }
    }
    created = jira_request("POST", "/rest/api/3/issue", payload)
    return created["key"]


def main() -> None:
    parser = argparse.ArgumentParser(description="Detecta deuda técnica y sincroniza con Jira Cloud Free.")
    parser.add_argument("--mode", choices=["pr", "audit"], required=True)
    parser.add_argument("--effective-rules", required=True, type=Path)
    parser.add_argument("--base-ref", default="origin/main")
    parser.add_argument("--audit-path", default="src")
    parser.add_argument("--max-files", type=int, default=15)
    args = parser.parse_args()

    effective_rules = json.loads(args.effective_rules.read_text(encoding="utf-8"))
    exclusions = effective_rules.get("evaluation_defaults", {}).get("global_exclusions", [])
    repo = os.environ.get("GITHUB_REPOSITORY", "unknown-repo")
    project_key = os.environ["JIRA_PROJECT_KEY"]

    if args.mode == "pr":
        target_payload = get_pr_diff(args.base_ref, exclusions)
        source_ref = f"PR/diff vs {args.base_ref}"
    else:
        files = [
            str(p)
            for p in Path(args.audit_path).rglob("*")
            if p.is_file() and not is_excluded(str(p), exclusions)
        ][: args.max_files]
        chunks = []
        for fpath in files:
            try:
                txt = Path(fpath).read_text(encoding="utf-8", errors="ignore")[:8000]
                chunks.append(f"=== FILE: {fpath} ===\n{txt}")
            except OSError:
                continue
        target_payload = "\n\n".join(chunks)
        source_ref = f"Audit batch ({args.audit_path})"

    if not target_payload.strip():
        print("Sin cambios o archivos elegibles para analizar.")
        return

    findings = call_llm_detector(effective_rules, target_payload, args.mode)
    print(f"Hallazgos detectados: {len(findings)}")

    for finding in findings:
        fp = compute_fingerprint(repo, finding)
        existing_key = find_open_jira_issue(project_key, fp)
        if existing_key:
            comment_jira_issue(existing_key, finding, fp, source_ref)
            print(f"Actualizado ticket existente {existing_key} (fingerprint {fp})")
        else:
            new_key = create_jira_issue(project_key, repo, finding, fp, source_ref)
            print(f"Creado ticket {new_key} (fingerprint {fp})")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"::error::{exc}", file=sys.stderr)
        sys.exit(1)
