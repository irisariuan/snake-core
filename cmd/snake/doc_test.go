package main

import (
	"os"
	"strings"
	"testing"
)

// docs/COMMAND.md quotes the help texts: a change of one goes there too.
func TestCommandDoc(t *testing.T) {
	b, err := os.ReadFile("../../docs/COMMAND.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.ReplaceAll(string(b), "\r\n", "\n")
	for name, text := range map[string]string{
		"snake": mainUsage, "snake server": serverUsage, "snake control": controlUsage, "snake computers": computersUsage,
	} {
		if !strings.Contains(doc, "<!-- help: "+name+" -->\n```\n"+text+"```\n") {
			t.Errorf("docs/COMMAND.md does not have the present text of %q help", name)
		}
	}
}
