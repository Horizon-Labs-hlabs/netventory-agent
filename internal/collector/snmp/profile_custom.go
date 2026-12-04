package snmp

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

const maxCustomOIDs = 50

type customOID struct {
	Name string `json:"name"`
	OID  string `json:"oid"`
	Mode string `json:"mode"`
}

var (
	oidRE      = regexp.MustCompile(`^\.?[0-2](\.(0|[1-9][0-9]{0,9}))+$`)
	attrNameRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
)

// parseCustomOIDs reads `[{"name":"x","oid":"1.3…","mode":"get|walk"}]`.
func parseCustomOIDs(s string) ([]customOID, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	var list []customOID
	if err := json.Unmarshal([]byte(s), &list); err != nil {
		return nil, fmt.Errorf("custom_oids must be a JSON array of {name, oid, mode}: %w", err)
	}
	if len(list) > maxCustomOIDs {
		return nil, fmt.Errorf("custom_oids: at most %d entries", maxCustomOIDs)
	}
	names := map[string]bool{}
	for i := range list {
		c := &list[i]
		c.Name = strings.ToLower(strings.TrimSpace(c.Name))
		c.OID = norm(strings.TrimSpace(c.OID))
		c.Mode = strings.ToLower(strings.TrimSpace(c.Mode))
		if c.Mode == "" {
			c.Mode = "get"
		}
		if !attrNameRE.MatchString(c.Name) {
			return nil, fmt.Errorf("custom_oids[%d]: name must match [a-z][a-z0-9_]*", i)
		}
		if names[c.Name] {
			return nil, fmt.Errorf("custom_oids[%d]: duplicate name %q", i, c.Name)
		}
		names[c.Name] = true
		if !oidRE.MatchString(c.OID) || strings.Count(c.OID, ".") > 127 {
			return nil, fmt.Errorf("custom_oids[%d]: %q is not a numeric OID", i, c.OID)
		}
		if c.Mode != "get" && c.Mode != "walk" {
			return nil, fmt.Errorf("custom_oids[%d]: mode must be get or walk", i)
		}
	}
	return list, nil
}

// collectCustom stores the configured OIDs as record attributes. A walk is
// rendered as "index=value" pairs.
func collectCustom(s session, d *device, list []customOID) {
	var gets []string
	for _, c := range list {
		if c.Mode == "get" {
			gets = append(gets, c.OID)
		}
	}
	var got map[string]any
	if len(gets) > 0 {
		v, err := s.Get(gets...)
		if err != nil {
			d.warnf("custom OIDs: %v", err)
		} else {
			got = map[string]any{}
			for k, p := range v {
				got[k] = str(p)
			}
		}
	}
	for _, c := range list {
		switch c.Mode {
		case "get":
			if val, ok := got[c.OID]; ok {
				setAttr(d.rec.Attributes, c.Name, truncate(fmt.Sprint(val), 1000))
			}
		case "walk":
			rows, err := s.Walk(c.OID)
			if err != nil {
				d.warnf("custom OID %s: %v", c.Name, err)
				continue
			}
			parts := make([]string, 0, len(rows))
			for i, r := range rows {
				if i >= 200 {
					break
				}
				idx := strings.TrimPrefix(r.Name, c.OID+".")
				parts = append(parts, idx+"="+str(r))
			}
			setAttr(d.rec.Attributes, c.Name, truncate(strings.Join(parts, "; "), 2000))
		}
	}
}
