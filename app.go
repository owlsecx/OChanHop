package main

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	appName    = "OChanHop"
	appVersion = "1.0.1"
	appAuthor  = "khaled.s.haddad"
	appWebsite = "owlsec.org"
	appTagline = "Wi-Fi Channel Plan / Hopper Analyzer"
	appModules = "Analyze Survey │ Channel Maps │ Reg Domains │ Demo"
	bannerWord = "OCHANHOP"
)

type Config struct {
	Rows       int    `json:"table_rows"`
	Domain     string `json:"reg_domain"`
	SaveDir    string `json:"save_dir"`
	Clipboard  bool   `json:"clipboard"`
	MaxHistory int    `json:"max_history"`
	UTC        bool   `json:"utc_timestamps"`
}

func defaultConfig() Config {
	return Config{Rows: 300, Domain: "US", SaveDir: filepath.Join(homeDir, "Documents"), Clipboard: true, MaxHistory: 500}
}

func (c *Config) sanitize() {
	c.Rows = max(10, min(c.Rows, 5000))
	if lookupDomain(c.Domain) == nil {
		c.Domain = "US"
	}
}

func toolSettings() []setting {
	return []setting{
		{"Rows in tables", func() string { return strconv.Itoa(CFG.Rows) }, func() {
			CFG.Rows = askInt("Rows in tables", CFG.Rows, 10, 5000)
		}},
		{"Regulatory domain", func() string { return CFG.Domain }, func() {
			v := strings.ToUpper(strings.TrimSpace(ask("Regulatory domain (US/EU/JP/CN/AU/KR/BR/IN/WW)")))
			if lookupDomain(v) != nil {
				CFG.Domain = v
			} else {
				warnMsg("Unknown domain code — keeping " + CFG.Domain)
			}
		}},
	}
}

func lookupDomain(code string) *regDomain {
	code = strings.ToUpper(strings.TrimSpace(code))
	for i := range regDomains {
		if regDomains[i].Code == code {
			return &regDomains[i]
		}
	}
	return nil
}

func dfsChannelSet() map[int]bool {
	m := map[int]bool{}
	for _, c := range build5() {
		if c.DFS {
			m[c.Num] = true
		}
	}
	return m
}

func regComplianceFindings(obs []apObs, domainCode string) []Finding {
	d := lookupDomain(domainCode)
	if d == nil {
		return nil
	}
	dfs := dfsChannelSet()
	var out []Finding
	seen := map[string]bool{}
	dfsNoted := false
	for _, o := range obs {
		band := chanBandOf(o.Channel)
		key := func(id string) string { return id + "|" + o.BSSID + "|" + strconv.Itoa(o.Channel) }
		switch {
		case band == "2.4GHz" && o.Channel > d.Ch24Max:
			if k := key("REG-24"); !seen[k] {
				seen[k] = true
				out = append(out, Finding{
					ID: "REG-24-DISALLOWED", Severity: SevHigh,
					Title:   "2.4 GHz channel disallowed in " + d.Code,
					Subject: o.BSSID + " ch " + strconv.Itoa(o.Channel),
					Description: fmt.Sprintf("%s (%s) is on 2.4 GHz channel %d; %s permits only up to channel %d. Transmitting here is non-compliant.",
						o.BSSID, firstNonEmpty(o.SSID, "(hidden)"), o.Channel, d.Name, d.Ch24Max),
					Remediation: "Move the AP to an authorized channel (≤ " + strconv.Itoa(d.Ch24Max) + ") for " + d.Code + ".",
					ATTCK:       []string{"T1040"},
				})
			}
		case band == "5GHz" && !d.Allow5:
			out = append(out, Finding{ID: "REG-5-NOTALLOWED", Severity: SevHigh,
				Title: "5 GHz not authorized in " + d.Code, Subject: o.BSSID + " ch " + strconv.Itoa(o.Channel),
				Description: fmt.Sprintf("%s operates on 5 GHz but %s does not authorize it.", o.BSSID, d.Name),
				Remediation: "Disable 5 GHz radio or relocate to an authorized band.", ATTCK: []string{"T1040"}})
		case band == "6GHz" && !d.Allow6:
			out = append(out, Finding{ID: "REG-6-NOTALLOWED", Severity: SevHigh,
				Title: "6 GHz not authorized in " + d.Code, Subject: o.BSSID + " ch " + strconv.Itoa(o.Channel),
				Description: fmt.Sprintf("%s operates on 6 GHz but %s does not authorize it (or it is restricted).", o.BSSID, d.Name),
				Remediation: "Disable 6 GHz radio for this regulatory domain.", ATTCK: []string{"T1040"}})
		}
		if band == "5GHz" && dfs[o.Channel] && !dfsNoted {
			dfsNoted = true
			out = append(out, Finding{ID: "REG-DFS", Severity: SevInfo,
				Title: "DFS channel in use — radar avoidance required", Subject: "ch " + strconv.Itoa(o.Channel),
				Description: "One or more APs use a DFS channel. DFS requires radar detection and channel vacation (CAC); confirm the radios are DFS-certified for " + d.Code + ".",
				Remediation: "Prefer non-DFS channels for latency-sensitive use, or verify DFS/CAC behaviour.", ATTCK: []string{"T1040"}})
		}
	}
	return out
}
