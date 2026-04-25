package main

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"
)

var (
	permDefsOnce sync.Once
	permDefs     *PermissionDefinitions
	permDefsErr  error
)

type PermissionDef struct {
	Name                string `json:"name"`
	GrantMode           string `json:"grantMode"`
	AvailableLevel      string `json:"availableLevel"`
	AvailableType       string `json:"availableType"`
	Since               int    `json:"since"`
	Deprecated          string `json:"deprecated"`
	ProvisionEnable     bool   `json:"provisionEnable"`
	DistributedSceneEnable bool `json:"distributedSceneEnable"`
}

type PermissionDefinitions struct {
	DefinePermissions []PermissionDef `json:"definePermissions"`
	nameMap           map[string]*PermissionDef
	caseMap           map[string]string
	shortMap          map[string]string
}

func loadPermDefs() (*PermissionDefinitions, error) {
	permDefsOnce.Do(func() {
		data, err := GetEmbeddedPermDefs()
		if err != nil {
			permDefsErr = fmt.Errorf("failed to load permission definitions: %w", err)
			return
		}
		var defs PermissionDefinitions
		if err := json.Unmarshal(data, &defs); err != nil {
			permDefsErr = fmt.Errorf("failed to parse permission definitions: %w", err)
			return
		}
		defs.buildMaps()
		permDefs = &defs
	})
	return permDefs, permDefsErr
}

func (d *PermissionDefinitions) buildMaps() {
	d.nameMap = make(map[string]*PermissionDef)
	d.caseMap = make(map[string]string)
	d.shortMap = make(map[string]string)

	for i := range d.DefinePermissions {
		p := &d.DefinePermissions[i]
		d.nameMap[p.Name] = p
		d.caseMap[strings.ToLower(p.Name)] = p.Name
		parts := strings.Split(p.Name, ".")
		if len(parts) > 0 {
			short := parts[len(parts)-1]
			d.shortMap[strings.ToLower(short)] = p.Name
		}
	}
}

func MapPermission(perm string, allowList bool) (interface{}, error) {
	defs, err := loadPermDefs()
	if err != nil {
		return nil, err
	}

	origPerm := perm
	perm = strings.ToLower(perm)

	if allowList && strings.HasPrefix(perm, "[") {
		perm = perm[1:]
	} else {
		allowList = false
	}

	if fullName, ok := defs.caseMap[perm]; ok {
		return fullName, nil
	}

	if strings.HasPrefix(perm, "-") {
		perm = perm[1:]
		candidates := []string{
			"ohos.permission." + perm,
			"ohos.permission.kernel." + perm,
		}
		for _, c := range candidates {
			if fullName, ok := defs.caseMap[strings.ToLower(c)]; ok {
				return fullName, nil
			}
		}
		if fullName, ok := defs.shortMap[strings.ToLower(perm)]; ok {
			return fullName, nil
		}
		return nil, fmt.Errorf("permission %s not found in permission definitions", origPerm)
	}

	if strings.HasPrefix(perm, "+") {
		pattern := perm[1:]
		var matched []string
		for k, v := range defs.caseMap {
			if ok, _ := regexp.MatchString("(?i)^"+pattern+"$", k); ok {
				matched = append(matched, v)
			}
		}
		if len(matched) == 0 {
			return nil, fmt.Errorf("permission %s not found in permission definitions", origPerm)
		}
		if len(matched) == 1 {
			return matched[0], nil
		}
		if allowList {
			return matched, nil
		}
		return nil, fmt.Errorf("permission %s is ambiguous, matched %v", origPerm, matched)
	}

	if strings.HasPrefix(perm, "!") {
		pattern := perm[1:]
		var matched []string
		for k, v := range defs.shortMap {
			if m, _ := regexp.MatchString("(?i)^"+pattern+"$", k); m {
				matched = append(matched, v)
			}
		}
		if len(matched) == 0 {
			return nil, fmt.Errorf("permission %s not found in permission definitions", origPerm)
		}
		if len(matched) == 1 {
			return matched[0], nil
		}
		if allowList {
			return matched, nil
		}
		return nil, fmt.Errorf("permission %s is ambiguous, matched %v", origPerm, matched)
	}

	return MapPermission("-"+perm, allowList)
}

func MapPermissionList(perms []string) ([]string, error) {
	if perms == nil {
		return nil, nil
	}
	var res []string
	for _, perm := range perms {
		result, err := MapPermission(perm, true)
		if err != nil {
			return nil, err
		}
		switch v := result.(type) {
		case string:
			res = append(res, v)
		case []string:
			res = append(res, v...)
		}
	}
	return res, nil
}

func GetPermDef(name string) (*PermissionDef, error) {
	defs, err := loadPermDefs()
	if err != nil {
		return nil, err
	}
	if def, ok := defs.nameMap[name]; ok {
		return def, nil
	}
	return nil, fmt.Errorf("permission %s not found", name)
}
