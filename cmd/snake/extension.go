package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// extensionCmd runs the tests of an extension. Both files are read here: the
// helper never opens a file for someone else.
func extensionCmd(args []string) error {
	if len(args) < 2 || len(args) > 3 || args[0] != "test" {
		return errors.New("write it as in: snake extension test work-hours.js")
	}
	code, tests := args[1], ""
	if len(args) == 3 {
		tests = args[2]
	} else {
		ext := filepath.Ext(code)
		tests = strings.TrimSuffix(code, ext) + ".test" + ext
	}
	var q struct {
		Code  string `json:"code"`
		Tests string `json:"tests"`
	}
	for path, to := range map[string]*string{code: &q.Code, tests: &q.Tests} {
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		*to = string(b)
	}
	type problem struct {
		Message string `json:"message,omitempty"`
		Line    int    `json:"line,omitempty"`
		Column  int    `json:"column,omitempty"`
	}
	var out struct {
		Tests []struct {
			Name   string `json:"name"`
			Passed bool   `json:"passed"`
			problem
			Log []string `json:"log,omitempty"`
		} `json:"tests"`
		Log   []string `json:"log,omitempty"`
		Error *struct {
			Kind string `json:"kind"`
			problem
		} `json:"error,omitempty"`
		InCode bool `json:"in_code,omitempty"`
	}
	if err := callFor(30*time.Second, "", "POST", "/v1/extensions/test", q, &out); err != nil {
		return err
	}
	where := func(p problem) string {
		if p.Line > 0 {
			return fmt.Sprintf("line %d: %s", p.Line, line(p.Message))
		}
		return line(p.Message)
	}
	failed := 0
	for _, t := range out.Tests {
		if !t.Passed {
			failed++
		}
	}
	if err := show(out, func() {
		for _, l := range out.Log {
			fmt.Println(line(l))
		}
		for _, t := range out.Tests {
			if t.Passed {
				fmt.Println("ok    " + line(t.Name))
			} else {
				fmt.Printf("FAIL  %s\n      %s\n", line(t.Name), where(t.problem))
			}
			for _, l := range t.Log {
				fmt.Println("      | " + line(l))
			}
		}
		if len(out.Tests) > 0 {
			fmt.Println()
		}
		if out.Error == nil && failed == 0 {
			fmt.Printf("all tests passed (%d)\n", len(out.Tests))
		}
	}); err != nil {
		return err
	}
	if out.Error != nil {
		file := tests
		if out.InCode {
			file = code
		}
		return fmt.Errorf("%s: %s", file, where(out.Error.problem))
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d tests failed", failed, len(out.Tests))
	}
	return nil
}
