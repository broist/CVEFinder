package main

import "strings"

// distroEcosystem az /etc/os-release alapján az OSV ökoszisztéma nevét adja.
func distroEcosystem(osr map[string]string) string {
	id, ver := strings.ToLower(osr["ID"]), osr["VERSION_ID"]
	major, _, _ := strings.Cut(ver, ".")
	switch id {
	case "debian":
		if major != "" {
			return "Debian:" + major
		}
	case "ubuntu":
		if ver != "" {
			if strings.Contains(osr["VERSION"], "LTS") {
				return "Ubuntu:" + ver + ":LTS"
			}
			return "Ubuntu:" + ver
		}
	case "alpine":
		p := strings.Split(ver, ".")
		if len(p) >= 2 {
			return "Alpine:v" + p[0] + "." + p[1]
		}
	case "rocky":
		return "Rocky Linux:" + major
	case "almalinux":
		return "AlmaLinux:" + major
	}
	return ""
}
