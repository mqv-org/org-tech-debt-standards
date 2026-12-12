import argparse
import json
import sys
from pathlib import Path
import yaml

SEVERITY_RANK = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

FORBIDDEN_REPO_KEYS = {
    "allow_repo_override",
    "merge_strategy",
    "merge_behavior",
    "disable_org_rule",
    "override_rules",
    "overrides",
    "min_severity_to_create_jira",
}


def load_yaml(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    if not isinstance(data, dict):
        raise ValueError(f"El archivo {path} debe contener un objeto YAML en la raíz.")
    return data


def validate_no_override_attempts(repo_data: dict, org_rule_ids: set[str], warnings: list[str]) -> None:
    # 1. Claves prohibidas en la raíz o en enforcement del repo
    for key in FORBIDDEN_REPO_KEYS:
        if key in repo_data:
            raise ValueError(f"Violación de política: la clave '{key}' no está permitida en reglas de repositorio.")

    enforcement = repo_data.get("enforcement")
    if isinstance(enforcement, dict):
        for key in FORBIDDEN_REPO_KEYS:
            if key in enforcement:
                raise ValueError(f"Violación de política: '{key}' no está permitida dentro de 'enforcement' en un repo.")
        if enforcement.get("allow_repo_override") is True:
            raise ValueError("Violación de política: no se permite habilitar 'allow_repo_override' desde un repositorio.")

    # 2. Reglas extra que intenten reutilizar un ID ORG-* o alterar severidades globales
    for rule in repo_data.get("extra_rules") or []:
        rule_id = str(rule.get("id", "")).strip()
        if rule_id in org_rule_ids or rule_id.startswith("ORG-"):
            raise ValueError(
                f"Violación de política: la regla '{rule_id}' intenta sobrescribir o colisionar con reglas organizacionales."
            )
        if "overrides_org_rule" in rule or "disables_org_rule" in rule:
            raise ValueError(f"Violación de política: la regla '{rule_id}' intenta modificar una regla organizacional.")

    # Si hubo alguna advertencia, la registramos en stderr
    for w in warnings:
        print(f"::warning::{w}", file=sys.stderr)


def build_effective_rules(org_path: Path, repo_path: Path | None) -> dict:
    org_data = load_yaml(org_path)
    warnings: list[str] = []

    enforcement = org_data.get("enforcement", {})
    allowed_categories = set(enforcement.get("allowed_categories", []))
    defaults = org_data.get("evaluation_defaults", {})

    org_rules = org_data.get("rules") or []
    org_rule_ids = {str(r.get("id", "")).strip() for r in org_rules if r.get("id")}

    effective_rules = []
    for r in org_rules:
        rule_copy = dict(r)
        rule_copy["origin"] = "organization"
        rule_copy["mandatory"] = True
        effective_rules.append(rule_copy)

    repo_context = {}
    if repo_path and repo_path.exists():
        repo_data = load_yaml(repo_path)
        validate_no_override_attempts(repo_data, org_rule_ids, warnings)

        repo_context = repo_data.get("repo_context") or {}
        for r in repo_data.get("extra_rules") or []:
            category = r.get("category")
            if allowed_categories and category not in allowed_categories:
                raise ValueError(
                    f"Categoría no permitida '{category}' en la regla '{r.get('id')}'. "
                    f"Permitidas: {sorted(allowed_categories)}"
                )

            sev = str(r.get("severity", "medium")).lower()
            min_sev = str(defaults.get("min_severity_to_create_jira", "low")).lower()
            if sev not in SEVERITY_RANK:
                raise ValueError(f"Severidad inválida '{sev}' en la regla '{r.get('id')}'.")

            # Si una regla extra tiene severidad menor al mínimo global de Jira, se mantiene pero se marca
            below_jira_threshold = SEVERITY_RANK[sev] < SEVERITY_RANK.get(min_sev, 1)

            rule_copy = dict(r)
            rule_copy["origin"] = "repository"
            rule_copy["mandatory"] = False
            rule_copy["below_jira_threshold"] = below_jira_threshold
            effective_rules.append(rule_copy)
    else:
        warnings.append("No se encontró .github/tech-debt-rules.yml en el repositorio; se usarán solo reglas de la organización.")
        for w in warnings:
            print(f"::warning::{w}", file=sys.stderr)

    return {
        "schema_version": org_data.get("version", "1.0"),
        "merge_strategy": "strict_union",
        "allowed_categories": sorted(allowed_categories),
        "evaluation_defaults": defaults,
        "repo_context": repo_context,
        "total_rules": len(effective_rules),
        "rules": effective_rules,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Carga y une reglas org + repo sin sobrescritura.")
    parser.add_argument("--org-rules", required=True, type=Path, help="Ruta a org-rules.yml")
    parser.add_argument("--repo-rules", required=False, type=Path, help="Ruta a .github/tech-debt-rules.yml")
    parser.add_argument("--output", required=True, type=Path, help="Ruta de salida JSON")
    args = parser.parse_args()

    try:
        effective = build_effective_rules(args.org_rules, args.repo_rules)
    except ValueError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        sys.exit(1)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8") as f:
        json.dump(effective, f, ensure_ascii=False, indent=2)

    print(f"Reglas efectivas generadas: {effective['total_rules']} -> {args.output}")


if __name__ == "__main__":
    main()
