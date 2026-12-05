// Package protocol defines the wire format between the agent and netventory
// (/api/agent/v1).
package protocol

import (
	"encoding/json"
	"strings"
	"time"
	"unicode"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
)

// Version is the agent protocol version sent on register.
const Version = 1

// BasePath is appended to NV_URL.
const BasePath = "/api/agent/v1"

// Source kinds the agent can execute.
const (
	KindNetscan = "agent_netscan"
	KindSNMP    = "agent_snmp"
)

// HTTPKinds are the HTTP sources the agent can fetch instead of the server
// (capability "http"); they run the connectors of the shared module.
var HTTPKinds = []string{"proxmox", "vcenter", "checkmk", "wazuh", "rancher", "pihole"}

// Capabilities this agent announces on register.
var Capabilities = []string{"netscan", "snmp", "http"}

// The record, status and test types are the ones of the shared connector
// module, so agent and server always agree on the wire format.
type (
	Record      = connector.Record
	Interface   = connector.Interface
	RelationRef = connector.RelationRef
	Status      = connector.Status
	TestResult  = connector.TestResult
	DNSRecord   = connector.DNSRecord
	Vuln        = connector.Vuln
)

// Status states.
const (
	StateOK      = "ok"
	StateWarn    = "warn"
	StateCrit    = "crit"
	StateUnknown = "unknown"
	StateOff     = "off"
)

// RegisterRequest is POST /register.
type RegisterRequest struct {
	Name     string   `json:"name"`
	Hostname string   `json:"hostname"`
	Version  string   `json:"version"`
	Arch     string   `json:"arch"`
	OS       string   `json:"os"`
	IPs      []string `json:"ips"`
	Protocol int      `json:"protocol"`
	// Missing means ["netscan","snmp"] (agents before 0.2.0).
	Capabilities []string `json:"capabilities,omitempty"`
}

type RegisterResponse struct {
	AgentID       string `json:"agent_id"`
	PollInterval  int    `json:"poll_interval"`
	ConfigVersion string `json:"config_version"`
}

// Job types.
const (
	JobRun  = "run"
	JobTest = "test"
)

type Job struct {
	ID          string `json:"id"`
	ConnectorID string `json:"connector_id"`
	Type        string `json:"type"`
}

// PollResponse is GET /poll.
type PollResponse struct {
	ConfigVersion string `json:"config_version"`
	Jobs          []Job  `json:"jobs"`
	PollInterval  int    `json:"poll_interval,omitempty"`
}

// Source is one data source the agent executes.
type Source struct {
	ID                string            `json:"id"`
	Name              string            `json:"name"`
	Kind              string            `json:"kind"`
	Enabled           bool              `json:"enabled"`
	InventoryInterval int               `json:"inventory_interval"`
	StatusInterval    int               `json:"status_interval"`
	Options           map[string]string `json:"options"`
	Secret            map[string]string `json:"secret"`
	Targets           []string          `json:"targets"`
	// HTTP sources only.
	BaseURL   string `json:"base_url"`
	VerifyTLS bool   `json:"verify_tls"`
	CAPEM     string `json:"ca_pem"`
}

// ConfigResponse is GET /config.
type ConfigResponse struct {
	ConfigVersion string   `json:"config_version"`
	Sources       []Source `json:"sources"`
}

// Result types.
const (
	ResultInventory = "inventory"
	ResultStatus    = "status"
)

// ResultUpload is POST /results/{connector_id}.
type ResultUpload struct {
	Type       string    `json:"type"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	Records    []Record  `json:"records,omitempty"`
	Statuses   []Status  `json:"statuses,omitempty"`
	Error      string    `json:"error"`
	// HTTP sources, with an inventory: nil means the source does not
	// provide them (the server keeps what it has).
	DNS        *[]DNSRecord `json:"-"`
	Vulns      *[]Vuln      `json:"-"`
	VulnsError string       `json:"-"`
}

// MarshalJSON always sends the list that belongs to the type, even when it
// is empty: an empty inventory means "nothing found", not "no data".
func (r ResultUpload) MarshalJSON() ([]byte, error) {
	if r.Type == ResultStatus {
		st := r.Statuses
		if st == nil {
			st = []Status{}
		}
		return json.Marshal(struct {
			Type       string    `json:"type"`
			StartedAt  time.Time `json:"started_at"`
			FinishedAt time.Time `json:"finished_at"`
			Statuses   []Status  `json:"statuses"`
			Error      string    `json:"error"`
		}{r.Type, r.StartedAt, r.FinishedAt, st, r.Error})
	}
	recs := r.Records
	if recs == nil {
		recs = []Record{}
	}
	return json.Marshal(struct {
		Type       string       `json:"type"`
		StartedAt  time.Time    `json:"started_at"`
		FinishedAt time.Time    `json:"finished_at"`
		Records    []Record     `json:"records"`
		Error      string       `json:"error"`
		DNS        *[]DNSRecord `json:"dns,omitempty"`
		Vulns      *[]Vuln      `json:"vulns,omitempty"`
		VulnsError string       `json:"vulns_error,omitempty"`
	}{r.Type, r.StartedAt, r.FinishedAt, recs, r.Error, r.DNS, r.Vulns, r.VulnsError})
}

// JobResult is POST /jobs/{id}/result.
type JobResult struct {
	OK    bool        `json:"ok"`
	Error string      `json:"error"`
	Test  *TestResult `json:"test"`
}

// SplitList splits list options (hosts, exclude, ports) that may be separated
// by commas, semicolons, spaces or newlines.
func SplitList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || unicode.IsSpace(r) })
}
