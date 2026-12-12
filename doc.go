// OChanHop — offline Wi-Fi channel planner with regulatory-compliance checks.
//
// Reads a survey / scan you already collected, scores co-channel and adjacent
// interference, flags channels not permitted in the selected regulatory domain
// (and DFS), and recommends a cleaner plan. Offline — it never keys a radio.
//
// Author  : khaled.s.haddad
// Website : owlsec.org
// License : GPL-3.0
// Go      : 1.21+ (standard library only)
package main
