package accesscontrol

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// CorePermissions applies the existing permission catalog to the workspace
// routes, including exports, reports and attachments. This is role-level
// authorization; ownership and classification checks remain separate concerns.
func CorePermissions(svc *RBACService) gin.HandlerFunc {
	return func(c *gin.Context) {
		resource, action := corePermission(c.Request.Method, c.FullPath())
		if resource == "" {
			c.Next()
			return
		}
		RequirePermission(svc, resource, action)(c)
	}
}

func corePermission(method, route string) (string, string) {
	path := strings.TrimPrefix(route, "/api/v1/")
	root := strings.SplitN(path, "/", 2)[0]
	action := "read"
	if method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions {
		action = "write"
	}
	switch root {
	case "entities":
		if method == http.MethodDelete {
			action = "delete"
		}
		return "entities", action
	case "cases", "projects", "alerts":
		if strings.Contains(path, "/brief-analytics/") && (strings.HasSuffix(path, "/monitoring") || strings.HasSuffix(path, "/capture")) {
			return "cases", "read"
		}
		if strings.HasSuffix(path, "/data-quality/monitoring") || strings.HasSuffix(path, "/brief-versions/compare") {
			return "cases", "read"
		}
		// The existing catalog uses cases:write for case/project mutations.
		return "cases", action
	case "graph":
		// POST expand/path compute results without changing domain records.
		return "entities", "read"
	case "timeline":
		return "entities", action
	case "workspace":
		// Personal preferences and inbox state do not mutate shared case data.
		return "cases", "read"
	case "watchlist", "patterns", "saved-searches":
		// Watchlists are personal subscriptions, not entity edits.
		return "entities", "read"
	case "monitoring":
		return "monitoring", "read"
	default:
		return "", ""
	}
}
