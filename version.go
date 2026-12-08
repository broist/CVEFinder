package main

import (
	"math"
	"strings"
)

// cmpVersion általános verzió-összehasonlítás (numerikus és alfabetikus szegmensek).
func cmpVersion(a, b string) int {
	a = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(a)), "v")
	b = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(b)), "v")
	for a != "" || b != "" {
		ta, ra := nextVerTok(a)
		tb, rb := nextVerTok(b)
		if c := cmpVerTok(ta, tb); c != 0 {
			return c
		}
		a, b = ra, rb
	}
	return 0
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func nextVerTok(s string) (string, string) {
	i := 0
	for i < len(s) && !isDigit(s[i]) && !(s[i] >= 'a' && s[i] <= 'z') {
		i++
	}
	s = s[i:]
	if s == "" {
		return "", ""
	}
	j := 1
	for j < len(s) && isDigit(s[j]) == isDigit(s[0]) && (isDigit(s[j]) || (s[j] >= 'a' && s[j] <= 'z')) {
		j++
	}
	return s[:j], s[j:]
}

func cmpVerTok(x, y string) int {
	switch {
	case x == y:
		return 0
	case x == "":
		if !isDigit(y[0]) {
			return 1 // 1.0 > 1.0rc1
		}
		return -1
	case y == "":
		return -cmpVerTok(y, x)
	}
	dx, dy := isDigit(x[0]), isDigit(y[0])
	switch {
	case dx && dy:
		x, y = strings.TrimLeft(x, "0"), strings.TrimLeft(y, "0")
		if len(x) != len(y) {
			if len(x) < len(y) {
				return -1
			}
			return 1
		}
		return strings.Compare(x, y)
	case dx:
		return 1
	case dy:
		return -1
	}
	return strings.Compare(x, y)
}

// cvss3Score CVSS v3.x vektorból alappontszámot számol.
func cvss3Score(vec string) (float64, bool) {
	if !strings.HasPrefix(vec, "CVSS:3") {
		return 0, false
	}
	m := map[string]string{}
	for _, p := range strings.Split(vec, "/")[1:] {
		if k, v, ok := strings.Cut(p, ":"); ok {
			m[k] = v
		}
	}
	av := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]]
	ac := map[string]float64{"L": 0.77, "H": 0.44}[m["AC"]]
	ui := map[string]float64{"N": 0.85, "R": 0.62}[m["UI"]]
	changed := m["S"] == "C"
	var pr float64
	switch m["PR"] {
	case "N":
		pr = 0.85
	case "L":
		pr = map[bool]float64{true: 0.68, false: 0.62}[changed]
	case "H":
		pr = map[bool]float64{true: 0.5, false: 0.27}[changed]
	}
	cia := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	c, ok1 := cia[m["C"]]
	i, ok2 := cia[m["I"]]
	a, ok3 := cia[m["A"]]
	if av == 0 || ac == 0 || ui == 0 || pr == 0 || !ok1 || !ok2 || !ok3 {
		return 0, false
	}
	iss := 1 - (1-c)*(1-i)*(1-a)
	impact := 6.42 * iss
	if changed {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	if impact <= 0 {
		return 0, true
	}
	expl := 8.22 * av * ac * pr * ui
	if changed {
		return roundup(math.Min(1.08*(impact+expl), 10)), true
	}
	return roundup(math.Min(impact+expl, 10)), true
}

func roundup(x float64) float64 {
	i := int64(math.Round(x * 100000))
	if i%10000 == 0 {
		return float64(i) / 100000
	}
	return (math.Floor(float64(i)/10000) + 1) / 10
}
