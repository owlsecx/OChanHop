package main

import (
	"strings"
)

func renderEngTables(ts []Table) string {
	var b strings.Builder
	for _, t := range ts {
		b.WriteString(t.Title + "\n")
		widths := make([]int, len(t.Headers))
		for i, h := range t.Headers {
			widths[i] = len(h)
		}
		for _, row := range t.Rows {
			for i := 0; i < len(widths) && i < len(row); i++ {
				if len(row[i]) > widths[i] {
					widths[i] = len(row[i])
				}
			}
		}
		pad := func(s string, w int) string { return s + strings.Repeat(" ", max(0, w-len(s))) }
		var hdr []string
		for i, h := range t.Headers {
			hdr = append(hdr, pad(h, widths[i]))
		}
		b.WriteString("  " + strings.Join(hdr, " │ ") + "\n")
		for _, row := range t.Rows {
			var cells []string
			for i := range t.Headers {
				v := ""
				if i < len(row) {
					v = row[i]
				}
				cells = append(cells, pad(v, widths[i]))
			}
			b.WriteString("  " + strings.Join(cells, " │ ") + "\n")
		}
		b.WriteString("\n")
	}
	return b.String()
}

func convert(rep *engReport, op, target string) *Report {
	r := newReport(op, firstNonEmpty(target, rep.Source))
	for _, kv := range rep.Stats {
		r.Add(kv.K, kv.V)
	}
	for _, f := range rep.Findings {
		r.AddFinding(Finding{
			ID: f.ID, Severity: strings.ToUpper(f.Sev), Title: f.Title,
			Subject: f.Loc, Description: f.Desc, Remediation: f.Rec, ATTCK: f.Mitre,
		})
	}
	if body := renderEngTables(rep.Tables); strings.TrimSpace(body) != "" {
		r.Body = body
	}
	for _, n := range rep.Notes {
		r.Note(n)
	}
	r.Note("Offline planning only — OChanHop never keys a radio or transmits.")
	return r
}
