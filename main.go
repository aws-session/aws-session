package main

import (
	"fmt"
	"github.com/aws-scope/aws-scope/internal/scope"
	"os"
)

var version = "dev"

func main() {
	app := scope.NewApp(os.Stdin, os.Stdout, os.Stderr)
	app.Version = version
	if err := app.Run(os.Args[1:]); err != nil {
		if e, ok := err.(*scope.ExitError); ok {
			os.Exit(e.Code)
		}
		fmt.Fprintln(os.Stderr, "aws-scope:", err)
		os.Exit(1)
	}
}
