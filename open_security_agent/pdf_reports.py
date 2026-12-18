"""PDF versions of the findings and fixes reports, with the same wording as the HTML ones."""
from . import pdf
from .html_reports import SEVERITY_RANK, TEXT, _entry, _when, context_notes, stack_summary

EXTRA = {
    "en": {"local_only": "Local files not analysed (ignored by git)",
           "local_only_note": "These paths are excluded by the repository's .gitignore, so they are not part of the "
                              "codebase. Review them separately if they reach production.",
           "limits": "Analysis limits reached", "finding": "Finding", "what_to_do": "What to do", "id": "ID",
           "page_footer": "Open Security Agent · candidates to confirm, not proof of exploitation",
           "analyzer_verified": "Closed and verified by the analyzers", "status": "Status"},
    "pt": {"local_only": "Arquivos locais não analisados (ignorados pelo git)",
           "local_only_note": "Estes caminhos estão no .gitignore do repositório, então não fazem parte do código. "
                              "Revise à parte se chegarem à produção.",
           "limits": "Limites de análise atingidos", "finding": "Achado", "what_to_do": "O que fazer", "id": "ID",
           "page_footer": "Open Security Agent · candidatos a confirmar, não prova de exploração",
           "analyzer_verified": "Fechados e verificados pela análise", "status": "Situação"},
}
MAX_ROWS = 600


def _sev(severity, t):
    return f"!sev:{severity} {t['sev'].get(severity, severity)}"


def _location(item):
    location = item.get("path") or "—"
    return f"{location}:{item['line']}" if item.get("line") else location


def _todo(item, how, lang):
    """Item guidance is written in English; in another language the catalog's translated advice is shown."""
    detail = item.get("detail") or {}
    notes = "".join(f"[{label}: {text}] " for label, text in context_notes(item, lang))
    if lang != "en" and how:
        return notes + how
    return notes + (detail.get("guidance") or how or "")


def _finding_rows(items, t, lang, limit=MAX_ROWS):
    rows = []
    for item in sorted(items, key=lambda f: (SEVERITY_RANK.get(f["severity"], 9), f["category"], f.get("path") or ""))[:limit]:
        name, _, how = _entry(item["category"], lang)
        subject = f"\n{item['subject']}" if item.get("subject") else ""
        rows.append([_sev(item["severity"], t), f"{name}{subject}", _location(item), _todo(item, how, lang)])
    return rows


def findings_pdf(assessment, lang="en"):
    t, x = TEXT[lang], EXTRA[lang]
    s = assessment["summary"]
    sev = s["by_severity"]
    target = assessment["target"]
    blocks = [("title", t["findings_title"]),
              ("subtitle", " · ".join(filter(None, [
                  f'{t["target"]}: {target.get("name") or "—"}',
                  f'{t["revision"]}: {target["revision"]}' if target.get("revision") else None,
                  f'{t["generated"]}: {_when(assessment["generated_at"])}',
                  f'{t["version"]}: {assessment["tool_version"]}']))),
              ("stats", [(s["actionable"], t["actionable"]), (f'!sev:high {sev["critical"] + sev["high"]}', t["high_plus"]),
                         (s["files_with_findings"], t["files_affected"]), (len(assessment.get("files", {})), t["files_scanned"]),
                         (sev["info"], t["pqc"])])]
    if assessment.get("limits_reached"):
        blocks.append(("warn", f'{x["limits"]}: ' + "; ".join(assessment["limits_reached"])))
    blocks.append(("h1", t["severity_mix"]))
    blocks.append(("table", [t["severity"], t["count"]],
                   [[_sev(k, t), sev.get(k, 0)] for k in ("critical", "high", "medium", "low", "unrated", "info") if sev.get(k)],
                   [2, 1]))
    categories = {}
    for f in assessment["findings"]:
        row = categories.setdefault(f["category"], {"count": 0, "severity": f["severity"]})
        row["count"] += 1
        if SEVERITY_RANK[f["severity"]] < SEVERITY_RANK[row["severity"]]:
            row["severity"] = f["severity"]
    if categories:
        blocks.append(("h1", t["by_category"]))
        blocks.append(("table", [t["category"], t["severity"], t["count"], t["how_to_fix"]],
                       [[_entry(c, lang)[0], _sev(r["severity"], t), r["count"], _entry(c, lang)[2]]
                        for c, r in sorted(categories.items(), key=lambda kv: (SEVERITY_RANK[kv[1]["severity"]], -kv[1]["count"]))],
                       [3, 1.2, 0.8, 5]))
    blocks.append(("h1", f'{t["all_findings"]} ({len(assessment["findings"])})'))
    if assessment["findings"]:
        blocks.append(("table", [t["severity"], x["finding"], t["location"], x["what_to_do"]],
                       _finding_rows(assessment["findings"], t, lang), [1.1, 2.6, 2.6, 3.4]))
        if len(assessment["findings"]) > MAX_ROWS:
            blocks.append(("muted", f"+ {len(assessment['findings']) - MAX_ROWS} (assessment.json)"))
    else:
        blocks.append(("p", t["none"]))
    stack = stack_summary(assessment, lang)
    if stack:
        blocks.append(("h1", t["data_layer_title"]))
        blocks.extend(("bullet", line) for line in stack)
        if len(stack) > 1:
            blocks.append(("muted", t["ruled_out_note"]))
    local = assessment.get("local_only") or {}
    if local.get("count"):
        blocks.append(("h1", f'{x["local_only"]} ({local["count"]})'))
        blocks.append(("muted", x["local_only_note"]))
        blocks.extend(("bullet", path) for path in local["paths"][:60])
    blocks.append(("h1", t["coverage"]))
    blocks.append(("table", [t["analyzer"], t["files_scanned"], t["count"], t["complete"]],
                   [[a["analyzer"] + (f' ({a["part"]})' if a.get("part") else ""),
                     "—" if a["files_scanned"] is None else a["files_scanned"],
                     s["by_analyzer"].get(a["analyzer"], 0), t["yes"] if a["complete"] else t["no"]]
                    for a in assessment["analyzers"]], [3, 1.2, 1, 1]))
    blocks.append(("muted", t["basis"]))
    return pdf.render(blocks, title=f'{t["findings_title"]} · {target.get("name") or ""}', footer=x["page_footer"])


def fixes_pdf(comparison, lang="en"):
    t, x = TEXT[lang], EXTRA[lang]
    c = comparison["counts"]
    target = comparison["target"]
    blocks = [("title", t["fixes_title"]),
              ("subtitle", f'{t["target"]}: {target.get("name") or "—"} · {t["before"]}: {_when(comparison["before"]["generated_at"])}'
                           f' · {t["after"]}: {_when(comparison["after"]["generated_at"])}')]
    for warning in comparison.get("warnings", []):
        blocks.append(("warn", t["warnings"].get(warning, warning)))
    combined = comparison.get("combined")
    rate = comparison["fix_rate"]
    rate_label = f"{rate:g}%" if rate is not None else t["not_verifiable"]
    if combined:
        blocks.append(("stats", [(f'{combined["fix_rate"]:g}%' if combined["fix_rate"] is not None else "—", t["combined_rate"]),
                                 (combined["verified_by_analyzers"], t["verified_by_analyzers"]),
                                 (combined["attested_by_reviewer"], t["attested_by_reviewer"]),
                                 (combined["open"], t["still_open"]),
                                 (combined["accepted_by_owner"], t["accepted_by_owner"])]))
        if combined["attested_without_evidence"]:
            blocks.append(("warn", t["manual_no_evidence"].format(n=combined["attested_without_evidence"])))
    blocks.append(("stats", [(rate_label, t["fix_rate"]), (c["fixed"], t["fixed"]),
                             (c.get("still_open_actionable", c["still_open"]), t["still_open"]),
                             (c.get("new_actionable", c["new"]), t["new"]), (comparison["files_changed"], t["files_changed"])]))
    verification = comparison.get("verification") or {}
    if verification.get("state") in ("partial", "not-verifiable") and verification.get("reasons"):
        blocks.append(("warn", "; ".join(verification["reasons"]) + ". " + t["limit_hint"]))
    sev = comparison["by_severity"]
    rows = [[_sev(k, t), sev["before"][k], sev["fixed"][k], sev["open"][k], sev["new"][k]]
            for k in ("critical", "high", "medium", "low", "unrated", "info") if sev["before"][k] or sev["new"][k]]
    if rows:
        blocks.append(("h1", t["progress"]))
        blocks.append(("table", ["", t["before"], t["fixed"], t["still_open"], t["new"]], rows, [2, 1, 1, 1, 1]))
    manual = comparison.get("manual")
    if manual:
        blocks.append(("h1", f'{t["manual_title"]} ({manual["total"]})'))
        blocks.append(("muted", t["manual_note"]))
        order = {"fixed": 0, "open": 1, "accepted": 2, "wont-fix": 3}
        blocks.append(("table", [x["id"], t["severity"], x["status"], x["finding"], t["evidence_col"]],
                       [[m["id"], _sev(m["severity"], t), t.get("status_" + m["status"], m["status"]),
                         m["title"] + (f'\n{m["path"]}{":" + str(m["line"]) if m.get("line") else ""}' if m.get("path") else ""),
                         m.get("evidence") or "—"]
                        for m in sorted(manual["findings"], key=lambda m: (order.get(m["status"], 9),
                                                                           SEVERITY_RANK.get(m["severity"], 9), m["id"]))],
                       [0.8, 1.1, 1.3, 4, 2.2]))
    for key, items in (("fixed_list", comparison["fixed"]), ("unverified", comparison["fixed_unverified"]),
                       ("open_list", comparison["still_open"]), ("new_list", comparison["new"])):
        if not items:
            continue
        blocks.append(("h1", f"{t[key]} ({len(items)})"))
        blocks.append(("table", [t["severity"], x["finding"], t["location"], x["what_to_do"]],
                       _finding_rows(items, t, lang), [1.1, 2.6, 2.6, 3.4]))
    blocks.append(("muted", f'{t["fix_basis"]} {t["basis"]}'))
    return pdf.render(blocks, title=f'{t["fixes_title"]} · {target.get("name") or ""}', footer=x["page_footer"])
