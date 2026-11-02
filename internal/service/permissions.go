package service

import (
	"github.com/HaniLabs/Toolify-sanitized-review/internal/interactive"
)

type PermissionOption struct {
	ID          string `json:"id"`
	Description string `json:"description"`
}
type PermissionCatalog struct {
	Operations        []PermissionOption `json:"operations"`
	DefaultOperations []string           `json:"default_operations"`
	HTTP              []PermissionOption `json:"http_operations"`
	Native            []PermissionOption `json:"native_operations"`
	Interactive       []PermissionOption `json:"interactive_operations"`
}

// Only the owner receives environment operation choices. These are policy
// configuration options, not a claim of runtime availability or authentication.
func permissionCatalog(env Environment) *PermissionCatalog {
	c := &PermissionCatalog{Operations: []PermissionOption{}, DefaultOperations: []string{}, HTTP: []PermissionOption{}, Native: []PermissionOption{}, Interactive: []PermissionOption{}}
	for _, tool := range Tools() {
		if ownerOperation(tool.Operation) || tool.Operation == "account.list" || tool.Operation == "capabilities" {
			continue
		}
		c.Operations = append(c.Operations, PermissionOption{tool.Operation, tool.Description})
		if allowedOperation(Account{Principals: []string{"reader"}}, "reader", tool.Operation) {
			c.DefaultOperations = append(c.DefaultOperations, tool.Operation)
		}
	}
	for _, r := range env.HTTPRules {
		c.HTTP = append(c.HTTP, PermissionOption{r.ID, r.Method + " " + r.URL})
	}
	for _, op := range env.NativeOperations {
		c.Native = append(c.Native, PermissionOption{op, "Configured native application operation"})
	}
	if env.AndroidWorkflowPolicy != nil {
		c.Interactive = append(c.Interactive, PermissionOption{env.AndroidWorkflowPolicy.Operation, "Owner-declared Android reset, input, submit and JSON result operation"})
	}
	if env.MacWorkflowPolicy != nil {
		c.Interactive = append(c.Interactive, PermissionOption{env.MacWorkflowPolicy.Operation, "Owner-declared macOS input, button and JSON result operation"})
	}
	if env.DesktopPolicy != nil {
		c.Interactive = append(c.Interactive, PermissionOption{desktopReadOperation, "Read only configured desktop accessibility fields"})
	}
	if env.InteractivePolicy != nil {
		ops := interactive.OperationIDs
		if env.InteractivePolicy.CompositePage != nil {
			ops = interactive.CompositeOperationIDs
		}
		for _, op := range ops {
			c.Interactive = append(c.Interactive, PermissionOption{op, "Within the configured browser page and control policy"})
		}
	}
	return c
}
