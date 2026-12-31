// Package skills embeds the companion skill placed in managed workers.
package skills

import _ "embed"

//go:embed stairgate/SKILL.md
var StairGate []byte
