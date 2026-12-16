package models

import "time"

// WhitelistList describes one whitelist hash and the permissions guarding it.
// Whitelist exempts IPs from blocking; Whitelist2 is a separate feed only and
// is never consulted by the block checks.
type WhitelistList struct {
	Name         string // URL and webhook suffix base: "whitelist" or "whitelist2"
	Label        string
	Key          string // Redis hash
	ViewPerm     string
	AddOnlyPerm  string
	ManagePerm   string
	AddAction    string // audit log actions
	RemoveAction string
	// TTL, when set, fixes every entry to expire TTL after its last add; adding
	// an existing entry refreshes it instead of failing.
	TTL time.Duration
}

var (
	Whitelist = WhitelistList{
		Name: "whitelist", Label: "Whitelist", Key: "ips_webhook2_whitelist",
		ViewPerm: "view_whitelist", AddOnlyPerm: "whitelist_ips", ManagePerm: "manage_whitelist",
		AddAction: "WHITELIST", RemoveAction: "UNWHITELIST",
	}
	Whitelist2 = WhitelistList{
		Name: "whitelist2", Label: "Whitelist 2", Key: "ips_webhook2_whitelist2",
		ViewPerm: "view_whitelist2", AddOnlyPerm: "whitelist2_ips", ManagePerm: "manage_whitelist2",
		AddAction: "WHITELIST2", RemoveAction: "UNWHITELIST2",
		TTL: 3 * time.Hour,
	}
)
