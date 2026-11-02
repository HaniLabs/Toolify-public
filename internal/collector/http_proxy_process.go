package collector

// HTTPProxyProcess records a host kernel epoch, never a device/app identity.
type HTTPProxyProcess struct {
	PID          int    `json:"pid"`
	Identity     string `json:"identity"`
	ProcessGroup int    `json:"process_group"`
}
