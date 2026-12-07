// Package config provides Sonar's built-in configuration, embedded at compile time.
package config

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"

	"github.com/shearer3000/Sonar/healthcheck"
)

//go:embed targets.json
var targetsJSON []byte

// Targets returns the default sites to check.
func Targets() ([]healthcheck.Target, error) {
	var file struct {
		Targets []healthcheck.Target `json:"targets"`
	}
	decoder := json.NewDecoder(bytes.NewReader(targetsJSON))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&file); err != nil {
		return nil, fmt.Errorf("parse targets.json: %w", err)
	}
	for i, target := range file.Targets {
		if target.Host == "" {
			return nil, fmt.Errorf("parse targets.json: target %d has no host", i)
		}
	}
	return file.Targets, nil
}

// MustTargets is like Targets but panics if the embedded file is invalid.
func MustTargets() []healthcheck.Target {
	targets, err := Targets()
	if err != nil {
		panic(err)
	}
	return targets
}
