package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/appleevents"
)

// Local foreground owner setup. It never sends an application operation or
// takes a service account/Cua lease. The OS may wait for the user's response.
func appleEventPermissionCommand(args []string) error {
	flags := flag.NewFlagSet("appleevent-permission", flag.ContinueOnError)
	request := flags.Bool("request", false, "Explicitly ask macOS for Automation consent; default only checks permission")
	if e := flags.Parse(args); e != nil {
		return e
	}
	if flags.NArg() != 0 {
		return errors.New("permission setup reads target and method JSON from stdin")
	}
	var input struct {
		Target appleevents.Target `json:"target"`
		Method appleevents.Method `json:"method"`
	}
	decoder := json.NewDecoder(io.LimitReader(os.Stdin, 65536))
	decoder.DisallowUnknownFields()
	if e := decoder.Decode(&input); e != nil {
		return e
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return errors.New("one permission request JSON object required")
	}
	var receipt appleevents.Receipt
	var e error
	if *request {
		fmt.Fprintln(os.Stderr, "Requesting macOS Automation permission for", input.Target.BundleID, "without sending an application operation; this foreground command may wait for local approval.")
		receipt, e = appleevents.RequestPermission(context.Background(), input.Target, input.Method)
	} else {
		receipt, e = appleevents.CheckPermission(context.Background(), input.Target, input.Method)
	}
	if outErr := json.NewEncoder(os.Stdout).Encode(receipt); outErr != nil {
		e = errors.Join(e, outErr)
	}
	return e
}
