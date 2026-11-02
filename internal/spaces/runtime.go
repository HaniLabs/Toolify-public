package spaces

import (
	"strconv"
	"strings"
)

// Deliberately one canonical literal address: no DNS, URL, IPv6 aliases or
// remote registration through this API. Registration and its token belong to
// the administrator's private Cua home, not to environment.put.
func directLoopback(name string) bool {
	const prefix = "direct:127.0.0.1:"
	if !strings.HasPrefix(name, prefix) {
		return false
	}
	port := strings.TrimPrefix(name, prefix)
	n, err := strconv.Atoi(port)
	return err == nil && n > 0 && n <= 65535 && strconv.Itoa(n) == port
}

type runtimeInfo struct {
	ID, Name, Kind, Runtime, State, Status, Location string
	RuntimeType                                      string `json:"runtime_type"`
	Endpoints                                        struct{ Env string }
	ProviderDetails                                  struct{ Provider, URL string } `json:"provider_details"`
}

func (r runtimeInfo) matches(target Target, requireName bool) bool {
	if r.ID != target.Name {
		return false
	}
	if directLoopback(target.Name) {
		url := "http://" + strings.TrimPrefix(target.Name, "direct:")
		// Released Cua 0.7.0's direct provider reports ready, not running, in
		// status; kind/runtime are empty, while runtime_type is direct.
		return r.Name == "127.0.0.1" && r.Kind == "" && r.Runtime == "" && r.RuntimeType == "direct" && r.Location == "direct" && r.State == "running" && r.Status == "ready" && r.Endpoints.Env == url && r.ProviderDetails.Provider == "direct" && r.ProviderDetails.URL == url
	}
	// Cua uses ready for the endpoint of a running managed VM as well. A
	// stopped/suspended VM must never inherit that readiness interpretation.
	statusMatches := r.Status == "" || r.Status == r.State || (r.State == "running" && r.Status == "ready")
	return localName.MatchString(target.Name) && (!requireName || r.Name == strings.TrimPrefix(target.Name, "local:")) && r.Kind == "vm" && r.Runtime == "qemu" && (r.RuntimeType == "" || r.RuntimeType == "qemu") && statusMatches
}
