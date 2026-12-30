package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/irisariuan/snake-core/shared/snakeypair"
	"github.com/irisariuan/snakey-protocol/snakey/pair"
	"github.com/irisariuan/snakey-protocol/snakey/pair/pairterm"
)

// Managing computers over the local network: "snake control" lets
// devices manage this one, "snake computers" keeps those this one
// manages, and -on runs a command on one of them.

const controlUsage = `snake control: let paired devices on your network manage this computer.
They may do what the Snake app here can, also see its activity and its
tunnels' keys and change every setting. They may not stop the helper or
choose who manages this computer.

  snake control                      whether it is on, and the devices
  snake control on [port=N] | off    switch it on or off
  snake control pair [-name N]       let a device in: shows icons to enter on it
  snake control remove <name>        let a device in no more
`

const computersUsage = `snake computers: computers on your network that this one manages.

  snake computers                    list them
  snake computers nearby             those that wait for a device now
  snake computers pair [<address>] [-name N]
                                     pair by entering the icons it shows; -name is what
                                     this computer is called there
  snake computers set <computer> name=N | address=A
  snake computers remove <computer>  forget one

  snake -on <computer> status        run a command there: all but start, stop,
                                     extension, control and computers
`

// onOthers are the commands -on is for.
var onOthers = []string{"status", "mode", "policies", "enable", "disable", "tunnels", "check", "import", "snakey", "remove",
	"activity", "test", "lookup", "logs", "pause", "resume", "server", "config"}

// remote is where the calls go with -on ("": this computer), and
// remoteName what that computer is called.
var remote, remoteName string

type controlView struct {
	On          bool `json:"on"`
	Port        int  `json:"port"`
	Controllers []struct {
		Name  string    `json:"name"`
		Added time.Time `json:"added"`
	} `json:"controllers"`
	Status struct {
		Running bool   `json:"running"`
		Error   string `json:"error,omitempty"`
		Seen    []struct {
			Name string    `json:"name"`
			From string    `json:"from"`
			At   time.Time `json:"at"`
		} `json:"seen,omitempty"`
	} `json:"status"`
	FileError string `json:"file_error,omitempty"`
}

var controlPairing = pairing{"/v1/control/pair", "It will see this computer's activity and its tunnels' keys, and may change every setting.\n" +
	"On it, add this computer to the ones it manages (a terminal: snake computers pair).", "may manage this computer"}

func controlCmd(args []string) error {
	var v controlView
	if len(args) == 0 {
		args = []string{"status"}
	}
	rest := args[1:]
	switch args[0] {
	case "status":
		if err := call("GET", "/v1/control", nil, &v); err != nil {
			return err
		}
		return show(v, v.print)
	case "on", "off":
		if err := call("GET", "/v1/control", nil, &v); err != nil {
			return err
		}
		port := v.Port
		if len(rest) == 1 && args[0] == "on" {
			p, ok := strings.CutPrefix(rest[0], "port=")
			n, err := strconv.Atoi(p)
			if !ok || err != nil || n < 1 || n > 65535 {
				return errors.New("write: snake control on port=7446")
			}
			port = n
		} else if len(rest) != 0 {
			return fmt.Errorf("snake control %s takes nothing else", args[0])
		}
		if err := call("PUT", "/v1/control", map[string]any{"on": args[0] == "on", "port": port}, &v); err != nil {
			return err
		}
		return show(v, v.print)
	case "pair":
		fs := flag.NewFlagSet("control pair", flag.ContinueOnError)
		name := fs.String("name", "", "the device's name (default: its own)")
		if pos, err := flags(fs, rest); err != nil {
			return err
		} else if len(pos) != 0 {
			return errors.New("name the device with -name")
		}
		stop, end := stopSignals()
		defer end()
		return pairWith(controlPairing, strings.TrimSpace(*name), os.Stdin, stop)
	case "remove":
		if len(rest) != 1 {
			return errors.New("name one device")
		}
		if err := call("DELETE", "/v1/control/controllers/"+url.PathEscape(rest[0]), nil, &v); err != nil {
			return err
		}
		return show(v, func() { fmt.Println("removed:", line(rest[0])) })
	case "help", "-h", "--help":
		fmt.Fprint(os.Stderr, controlUsage)
		return nil
	}
	return fmt.Errorf("unknown command \"control %s\" (snake control help lists them)", args[0])
}

func (v *controlView) print() {
	if v.FileError != "" {
		fmt.Println("the settings cannot be read:", line(v.FileError))
	}
	switch {
	case !v.On:
		fmt.Println("no device may manage this computer (snake control on)")
	case v.Status.Error != "":
		fmt.Println("on, but not running:", line(v.Status.Error))
	default:
		fmt.Printf("on: paired devices on your network may manage this computer, its tunnels' keys and activity included (TCP port %d)\n", v.Port)
	}
	if len(v.Controllers) == 0 {
		return
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "\nDEVICE\tADDED\tLAST SEEN")
	for _, c := range v.Controllers {
		seen := "-"
		for _, s := range v.Status.Seen {
			if s.Name == c.Name {
				seen = s.At.Local().Format("2006-01-02 15:04") + " from " + s.From
			}
		}
		fmt.Fprintf(w, "%s\t%s\t%s\n", line(c.Name), c.Added.Local().Format("2006-01-02"), line(seen))
	}
	w.Flush()
}

// stopSignals is told of Ctrl-C and the like until end.
func stopSignals() (stop chan os.Signal, end func()) {
	stop = make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	return stop, func() { signal.Stop(stop) }
}

type computer struct {
	ID    string    `json:"id"`
	Name  string    `json:"name"`
	Addr  string    `json:"addr"`
	Added time.Time `json:"added"`
}

func computersCmd(args []string) error {
	if len(args) == 0 {
		args = []string{"list"}
	}
	rest := args[1:]
	switch args[0] {
	case "list":
		var all []computer
		if err := call("GET", "/v1/computers", nil, &all); err != nil {
			return err
		}
		return show(all, func() {
			if len(all) == 0 {
				fmt.Println("none yet (snake computers pair)")
				return
			}
			w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "COMPUTER\tADDRESS\tID")
			for _, c := range all {
				fmt.Fprintf(w, "%s\t%s\t%s\n", line(c.Name), line(c.Addr), c.ID)
			}
			w.Flush()
		})
	case "nearby":
		all, err := nearbyComputers()
		if err != nil {
			return err
		}
		return show(all, func() {
			if len(all) == 0 {
				fmt.Println("no computer waits for a device (there: snake control pair)")
			}
			for _, n := range all {
				fmt.Printf("%s  %s\n", n.Addr, line(n.Name))
			}
		})
	case "pair":
		fs := flag.NewFlagSet("computers pair", flag.ContinueOnError)
		name := fs.String("name", "", "what this computer is called there (default: its own name)")
		pos, err := flags(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) > 1 {
			return errors.New("give one address")
		}
		if *name == "" {
			host, _ := os.Hostname()
			host, _, _ = strings.Cut(host, ".")
			*name = firstOf(host, "computer")
		}
		where := ""
		if len(pos) == 1 {
			where = pos[0]
		} else {
			all, err := nearbyComputers()
			if err != nil {
				return err
			}
			switch len(all) {
			case 0:
				return errors.New("no computer waits for a device: let it wait (there: snake control pair), or give its address")
			case 1:
				where = all[0].Addr
			default:
				for _, n := range all {
					fmt.Fprintf(os.Stderr, "%s  %s\n", n.Addr, line(n.Name))
				}
				return errors.New("several computers wait for a device: give the address of one")
			}
		}
		stop, end := stopSignals()
		defer end()
		return joinComputer(where, *name, os.Stdin, stop)
	case "set":
		if len(rest) != 2 {
			return errors.New("write: snake computers set <computer> name=N or address=A")
		}
		c, err := findComputer(rest[0])
		if err != nil {
			return err
		}
		k, v, _ := strings.Cut(rest[1], "=")
		field := map[string]string{"name": "name", "address": "addr"}[k]
		if field == "" || strings.TrimSpace(v) == "" {
			return errors.New("write: snake computers set <computer> name=N or address=A")
		}
		if err := call("PUT", "/v1/computers/"+url.PathEscape(c.ID), map[string]string{field: v}, &c); err != nil {
			return err
		}
		return show(c, func() { fmt.Println(line(c.Name), "at", line(c.Addr)) })
	case "remove":
		if len(rest) != 1 {
			return errors.New("name one computer")
		}
		c, err := findComputer(rest[0])
		if err != nil {
			return err
		}
		var all []computer
		if err := call("DELETE", "/v1/computers/"+url.PathEscape(c.ID), nil, &all); err != nil {
			return err
		}
		return show(all, func() {
			fmt.Println("removed:", line(c.Name))
			fmt.Println("(it still lists this one: remove it there too with snake control remove)")
		})
	case "help", "-h", "--help":
		fmt.Fprint(os.Stderr, computersUsage)
		return nil
	}
	return fmt.Errorf("unknown command \"computers %s\" (snake computers help lists them)", args[0])
}

type nearbyComputer struct {
	Name string `json:"name"`
	Addr string `json:"addr"`
}

func nearbyComputers() ([]nearbyComputer, error) {
	var all []nearbyComputer
	err := call("GET", "/v1/computers/nearby", nil, &all)
	for i := range all { // anyone on the network can send these
		all[i].Name = line(all[i].Name)
	}
	return all, err
}

// findComputer finds one by id or name.
func findComputer(which string) (computer, error) {
	var all, same []computer
	if err := call("GET", "/v1/computers", nil, &all); err != nil {
		return computer{}, err
	}
	for _, c := range all {
		if c.ID == which {
			return c, nil
		}
		if strings.EqualFold(c.Name, which) {
			same = append(same, c)
		}
	}
	switch len(same) {
	case 0:
		return computer{}, fmt.Errorf("no computer is called %q (snake computers lists them)", which)
	case 1:
		return same[0], nil
	}
	return computer{}, fmt.Errorf("%d computers are called %q: use the id (snake computers)", len(same), which)
}

// joinWait is how long the person at the other computer may take.
const joinWait = 6 * time.Minute

// joinComputer pairs with a computer that waits: it asks for the icons
// that the computer shows, or with one of an older version shows icons and
// asks whether they match.
func joinComputer(where, name string, in io.Reader, stop <-chan os.Signal) error {
	say := io.Writer(os.Stdout)
	if *asJSON {
		say = os.Stderr
	}
	lines := readLines(in)
	var j pairReply
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel() // stopped meanwhile: the helper lets the other side go
	joined := make(chan error, 1)
	go func() {
		joined <- callCtx(ctx, "", "POST", "/v1/computers/pair", map[string]any{"where": where, "name": name, "colors": true}, &j)
	}()
	select {
	case err := <-joined:
		if err != nil {
			return err
		}
	case <-stop:
		return errors.New("pairing stopped")
	}
	path := "/v1/computers/pair/" + url.PathEscape(j.ID) + "/answer"
	type outcome struct {
		computer
		Error string `json:"error"`
		err   error
	}
	answer := func(verdict any) (c outcome) {
		if c.err = callFor(joinWait, "", "POST", path, verdict, &c); c.err == nil && c.Error != "" {
			c.err = errors.New(c.Error)
		}
		return c
	}
	match := func(yes bool) any { return map[string]bool{"match": yes} }
	enter := string(j.Enter) == "true"
	asked := time.Now()
	if enter {
		fmt.Fprintln(say, "Type the 5 icons the other computer shows, in order, each with its color:\nred key, blue router, … (or ? for all icons and their names)")
		fmt.Fprint(say, "Icons: ")
	} else {
		fmt.Fprintln(say, "One side has an older version, or the connection was cut once, so there is nothing to enter.")
		fmt.Fprintln(say, "Compare these icons with the ones it shows, in order:")
		sayPairIcons(say, j.Icons)
		fmt.Fprint(say, "Are they the same? [yes/no] ")
	}
	for {
		select {
		case <-stop:
			answer(match(false)) // the other side need not wait
			return errors.New("pairing stopped")
		case l, ok := <-lines:
			if !ok {
				answer(match(false))
				return errors.New("no answer: pairing stopped")
			}
			if !l.at.After(asked) {
				continue
			}
			var verdict any
			if enter {
				if strings.TrimSpace(l.text) == "?" {
					pairterm.All(say)
					fmt.Fprint(say, "Icons: ")
					continue
				}
				icons, err := pair.ParseIcons(l.text)
				if err != nil {
					fmt.Fprintf(say, "%v\nIcons: ", err)
					continue
				}
				entered := make([]snakeypair.ColorIcon, len(icons))
				for i, c := range icons {
					entered[i] = snakeypair.ColorIcon{N: c.Icon, Color: c.Color}
				}
				verdict = map[string]any{"entered": entered}
			} else {
				yes, ok := yesOrNo(l.text)
				if !ok {
					fmt.Fprint(say, "Write yes or no: ")
					continue
				}
				if !yes {
					return answer(match(false)).err
				}
				fmt.Fprintln(say, "Now confirm on the other computer.")
				verdict = match(true)
			}
			done := make(chan outcome, 1)
			go func() { done <- answer(verdict) }()
			select {
			case c := <-done:
				if c.err != nil {
					return c.err
				}
				return show(c.computer, func() {
					fmt.Println("paired:", line(c.Name))
					fmt.Printf("try: snake -on %q status\n", line(c.Name))
				})
			case <-stop:
				return errors.New("stopped waiting; if it goes through there, the computers are still paired (snake computers)")
			}
		}
	}
}

// --- policies' switches and pausing, which work on other computers too

type policySwitch struct {
	ID        int    `json:"id"`
	Name      string `json:"name"`
	On        bool   `json:"on"`
	FolderOff bool   `json:"folder_off,omitempty"`
	Text      string `json:"text"`
}

func policySwitches() error {
	var all []policySwitch
	if err := call("GET", "/v1/policies", nil, &all); err != nil {
		return err
	}
	return show(all, func() {
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tPOLICY\tON\tNOW")
		for _, p := range all {
			on := yesNo(p.On)
			if p.FolderOff {
				on += " (its folder is off)"
			}
			fmt.Fprintf(w, "%d\t%s\t%s\t%s\n", p.ID, line(p.Name), on, line(p.Text))
		}
		w.Flush()
	})
}

func switchPolicy(which string, on bool) error {
	var all []policySwitch
	if err := call("GET", "/v1/policies", nil, &all); err != nil {
		return err
	}
	id, numErr := strconv.Atoi(which)
	var found []policySwitch
	for _, p := range all {
		if numErr == nil && p.ID == id {
			found = []policySwitch{p}
			break
		}
		if strings.EqualFold(p.Name, which) {
			found = append(found, p)
		}
	}
	if len(found) == 0 {
		return fmt.Errorf("no policy %q there", which)
	}
	if len(found) > 1 {
		return fmt.Errorf("%d policies are called %q: use the id", len(found), which)
	}
	// Its tunnels start again before it answers.
	if err := callFor(serverWait, "", "POST", "/v1/policies/"+strconv.Itoa(found[0].ID), map[string]bool{"on": on}, &all); err != nil {
		return err
	}
	return show(all, func() {
		fmt.Printf("%s: %s\n", line(found[0].Name), map[bool]string{true: "on", false: "off"}[on])
	})
}

func pause(cmd string, args []string) error {
	minutes := 0
	if len(args) > 1 || cmd == "resume" && len(args) > 0 {
		return errors.New("write: snake pause [minutes], or snake resume")
	}
	if len(args) == 1 {
		n, err := strconv.Atoi(args[0])
		if err != nil || n < 1 {
			return errors.New("write the minutes as a number")
		}
		minutes = n
	}
	var s statusReply
	if err := call("POST", "/v1/"+cmd, map[string]int{"minutes": minutes}, &s); err != nil {
		return err
	}
	return show(s, func() {
		switch {
		case cmd == "resume":
			fmt.Println("resumed")
		case minutes > 0:
			fmt.Printf("paused for %d minutes: connections go out directly\n", minutes)
		default:
			fmt.Println("paused until snake resume: connections go out directly")
		}
	})
}
