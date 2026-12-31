// Package profiles embeds the built-in profile documents. They are parsed and
// merged by package policy under the same rules as any other document.
package profiles

import "embed"

//go:embed *.yaml
var FS embed.FS
