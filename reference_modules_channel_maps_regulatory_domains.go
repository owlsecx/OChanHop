package main

import (
	"fmt"
	"strconv"
)

func channelMapReport() *Report {
	r := newReport("Wi-Fi Channel Maps", "reference")
	add := func(title string, chs []wifiChannel) {
		var rows [][]string
		for _, c := range chs {
			flags := ""
			if c.DFS {
				flags = "DFS"
			}
			if c.PSC {
				if flags != "" {
					flags += " "
				}
				flags += "PSC"
			}
			rows = append(rows, []string{strconv.Itoa(c.Num), strconv.Itoa(c.FreqM) + " MHz", c.Band, flags})
		}
		table([]string{"Ch", "Centre freq", "Band", "Flags"}, rows, nil)
		fmt.Println()
	}
	section("2.4 GHz")
	add("2.4", build24())
	section("5 GHz (DFS marked)")
	add("5", build5())
	section("6 GHz (PSC marked)")
	add("6", build6())
	r.AddHL("Channels (2.4/5/6)", fmt.Sprintf("%d / %d / %d", len(build24()), len(build5()), len(build6())))
	r.Add("Non-overlap 2.4 sets", "{1,6,11} · {1,5,9,13} · {1,7,13}")
	r.SkipPrint = true
	return r
}

func regDomainReport() *Report {
	r := newReport("Regulatory Domains", "reference")
	var rows [][]string
	for _, d := range regDomains {
		a5, a6 := "no", "no"
		if d.Allow5 {
			a5 = "yes"
		}
		if d.Allow6 {
			a6 = "yes"
		}
		rows = append(rows, []string{d.Code, trunc(d.Name, 22), strconv.Itoa(d.Ch24Max), a5, a6, trunc(d.Note, 40)})
	}
	table([]string{"Code", "Domain", "2.4 max", "5GHz", "6GHz", "Note"}, rows, nil)
	r.SkipPrint = true
	r.AddHL("Domains", strconv.Itoa(len(regDomains)))
	r.Note("Always operate within your local regulatory domain — power/channel limits are legally binding.")
	return r
}
