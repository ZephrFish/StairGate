package main

import (
	"flag"
	"io"
	"os"
	"strings"

	"stairgate/tests/acceptance"
	"stairgate/tests/benchmarks"
)

type report interface{ WriteMarkdown(io.Writer) error }

func (a *app) writeReport(r report, path string) error {
	if a.json {
		return a.print(r, nil)
	}
	if path == "" {
		return r.WriteMarkdown(a.out)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := r.WriteMarkdown(f); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func cmdTest(a *app, args []string) error {
	h, err := a.open()
	if err != nil {
		return err
	}
	f := flag.NewFlagSet("test", flag.ContinueOnError)
	only := f.String("only", "", "comma separated criteria, for example AC-03,AC-11")
	sbc := f.String("sandboxcheckr", "", "path of a Linux SandboxCheckr binary to use as an independent verifier")
	out := f.String("out", "", "write the report to a new file")
	pos, _, err := parse(f, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageErr("test takes no arguments")
	}
	o := acceptance.Options{SandboxCheckr: *sbc, KeepGoing: true, Log: a.logf}
	if *only != "" {
		o.Only = strings.Split(*only, ",")
	}
	r, err := acceptance.Run(a.ctx, h, o)
	if err != nil {
		return err
	}
	if err := a.writeReport(r, *out); err != nil {
		return err
	}
	if n := r.Failed() + r.Blocked(); n > 0 {
		return withCode(exitEnforcement, "%d criteria failed and %d could not be tested", r.Failed(), r.Blocked())
	}
	return nil
}

func cmdBenchmark(a *app, args []string) error {
	h, err := a.open()
	if err != nil {
		return err
	}
	f := flag.NewFlagSet("benchmark", flag.ContinueOnError)
	n := f.Int("samples", 5, "samples per measurement")
	out := f.String("out", "", "write the report to a new file")
	if _, _, err := parse(f, args); err != nil {
		return err
	}
	r, err := benchmarks.Run(a.ctx, h, benchmarks.Options{Samples: *n, Log: a.logf})
	if err != nil {
		return err
	}
	return a.writeReport(r, *out)
}
