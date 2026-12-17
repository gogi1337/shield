// Package detector is the adaptive engine: it learns normal traffic and
// decides the mitigation state.
package detector

import (
	"fmt"
	"strings"
)

// State is the mitigation state. The order matters: higher is stricter.
type State int

const (
	Normal State = iota
	Elevated
	Mitigating
	HighRisk
	Recovery
)

var stateNames = [...]string{"NORMAL", "ELEVATED", "MITIGATING", "HIGH_RISK", "RECOVERY"}

func (s State) String() string {
	if s < 0 || int(s) >= len(stateNames) {
		return fmt.Sprintf("State(%d)", int(s))
	}
	return stateNames[s]
}

// ParseState parses a state name, case-insensitively.
func ParseState(s string) (State, error) {
	for i, n := range stateNames {
		if strings.EqualFold(s, n) || strings.EqualFold(strings.ReplaceAll(s, "-", "_"), n) {
			return State(i), nil
		}
	}
	return 0, fmt.Errorf("unknown state %q (want one of %s)", s, strings.Join(stateNames[:], ", "))
}
