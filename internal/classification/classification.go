// Package classification centralizes the clearance scale used by API access
// checks. Unknown or absent classifications are denied on protected reads.
package classification

func RequiredLevel(label string) (int, bool) {
	switch label {
	case "public":
		return 0, true
	case "internal":
		return 1, true
	case "confidential":
		return 3, true
	case "secret":
		return 5, true
	default:
		return 0, false
	}
}

func CanRead(clearance int, label string) bool {
	required, ok := RequiredLevel(label)
	return ok && clearance >= required
}

func AllowedLabels(clearance int) []string {
	labels := []string{}
	for _, label := range []string{"public", "internal", "confidential", "secret"} {
		if CanRead(clearance, label) {
			labels = append(labels, label)
		}
	}
	return labels
}
