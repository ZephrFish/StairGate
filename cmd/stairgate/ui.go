package main

import (
	"flag"
	"fmt"

	"stairgate/internal/ui"
)

func cmdUI(a *app, args []string) error {
	h, err := a.open()
	if err != nil {
		return err
	}
	f := flag.NewFlagSet("ui", flag.ContinueOnError)
	port := f.Int("port", 0, "loopback port (0 picks a free one)")
	pos, _, err := parse(f, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageErr("ui takes no arguments")
	}
	return ui.Serve(a.ctx, h, *port, operator(), func(url string) { fmt.Fprintln(a.out, url) })
}
