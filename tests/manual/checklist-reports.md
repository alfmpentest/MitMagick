# Manual checklist — Report export (feature #15)

Exporters are unit-tested once landed (golden inputs staged). Here we verify the
report dialog and that outputs open in real viewers.

1. Report ▸ Export → HTML → file written; opens in a browser; graph/findings/
   history render; no broken layout.
2. Export → Markdown → renders in a Markdown viewer; headings/tables intact.
3. Export → XML-JSON → XML is well-formed (opens in an XML viewer / `xmllint`),
   JSON parses (`python3 -m json.tool`).
4. Export an EMPTY session → each format produces a valid (if sparse) document,
   no crash.
5. A node whose title/URL contains `<script>`, `&`, `"`, or XML-special chars →
   the exported HTML/XML escapes them (no injection, no malformed document).
6. Re-exporting the same session twice → byte-identical output (deterministic),
   so reports are diffable.
