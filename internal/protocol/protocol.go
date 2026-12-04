// Package protocol defines the wire format between the agent and netventory
// (/api/agent/v1). Record, Interface, RelationRef, Status and TestResult are
// JSON-identical to netventory's internal/connector types.
package protocol

import (
	"encoding/json"
	"strings"
	"time"
	"unicode"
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

// Record is one system as seen by one source, normalised.
type Record struct {
	ExternalID  string            `json:"external_id"`
	Type        string            `json:"type"`
	Name        string            `json:"name"`
	Hostname    string            `json:"hostname,omitempty"`
	FQDN        string            `json:"fqdn,omitempty"`
	Vendor      string            `json:"vendor,omitempty"`
	Model       string            `json:"model,omitempty"`
	Serial      string            `json:"serial,omitempty"`
	BIOSUUID    string            `json:"bios_uuid,omitempty"`
	OS          string            `json:"os,omitempty"`
	OSVersion   string            `json:"os_version,omitempty"`
	Interfaces  []Interface       `json:"interfaces,omitempty"`
	IPs         []string          `json:"ips,omitempty"`
	Relations   []RelationRef     `json:"relations,omitempty"`
	Attributes  map[string]string `json:"attributes,omitempty"`
	Labels      []string          `json:"labels,omitempty"`
	URL         string            `json:"url,omitempty"`
	Environment string            `json:"environment,omitempty"`
	AppURL      string            `json:"app_url,omitempty"`
}

type Interface struct {
	Name string   `json:"name"`
	MAC  string   `json:"mac,omitempty"`
	IPs  []string `json:"ips,omitempty"`
}

// RelationRef points at another record of the same source.
type RelationRef struct {
	Type             string `json:"type"`
	TargetExternalID string `json:"target"`
}

// Status states.
const (
	StateOK      = "ok"
	StateWarn    = "warn"
	StateCrit    = "crit"
	StateUnknown = "unknown"
	StateOff     = "off"
)

// Status is the current health of one record.
type Status struct {
	ExternalID string         `json:"external_id"`
	State      string         `json:"state"`
	Summary    string         `json:"summary"`
	Details    map[string]any `json:"details,omitempty"`
}

type TestResult struct {
	Version  string   `json:"version"`
	Message  string   `json:"message"`
	Warnings []string `json:"warnings"`
}

// RegisterRequest is POST /register.
type RegisterRequest struct {
	Name     string   `json:"name"`
	Hostname string   `json:"hostname"`
	Version  string   `json:"version"`
	Arch     string   `json:"arch"`
	OS       string   `json:"os"`
	IPs      []string `json:"ips"`
	Protocol int      `json:"protocol"`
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
		Type       string    `json:"type"`
		StartedAt  time.Time `json:"started_at"`
		FinishedAt time.Time `json:"finished_at"`
		Records    []Record  `json:"records"`
		Error      string    `json:"error"`
	}{r.Type, r.StartedAt, r.FinishedAt, recs, r.Error})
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
