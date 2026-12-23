package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var completionCases = []struct {
	line string
	want string
	not  string
}{
	{"cii ro", "route", ""},
	{"cii ", "ip censor groups", "run.json --mask"},
	{"cii route --tc", "--tcp", "--targets"},
	{"cii --ma", "--mask", "--html"},
	{"cii --mask --on", "--only", ""},
	{"cii data ", "update status sources", "run.json"},
	{"cii data update ", "", "status run.json"},
	{"cii completion ", "bash zsh fish", ""},
	{"cii watch --ev", "--every", ""},
	{"cii show --sv", "--svg", ""},
	{"cii show ", "run.json", "ip"},
	{"cii route ", "", "run.json ip"},
	{"cii --iface ", "", "run.json ip censor"},
	{"cii --lang ", "auto en ru", "run.json ip"},
	{"cii --dns q", "quad9", "cznic"},
	{"cii --svg ", "run.json", "ip"},
	{"cii --data-dir ", "sub", "run.json ip"},
	{"cii --only censor-d", "censor-dns censor-dpi", "censor-portal"},
	{"cii watch --skip mail,dn", "mail,dnsbl", ""},
	{"cii censor --mode dns,t", "dns,telegram dns,transport", "dns,portal"},
	{"cii --catalog J", "JP", "HK"},
}

const bashHarness = `
t() { COMP_WORDS=("$@"); COMP_CWORD=$(($# - 1)); _cii; printf '%s\n' "${COMPREPLY[@]}"; }
`

const zshHarness = `
compdef() { :; }
_message() { :; }
_files() { if [[ $1 == -/ ]]; then print sub; else print -l run.json sub; fi }
_describe() {
	local name=${@[-1]} item
	for item in "${(@P)name}"; do
		item=${${item//\\:/$'\1'}%%:*}
		[[ $item == ${words[CURRENT]}* ]] && print -r -- $item
	done
	return 0
}
compadd() {
	local item
	if [[ $1 == -a ]]; then set -- "${(@P)2}"; else shift; fi
	for item in "$@"; do [[ $item == ${words[CURRENT]}* ]] && print -r -- $item; done
	return 0
}
_values() {
	local before="" word=${words[CURRENT]} item
	[[ $word == *,* ]] && before="${word%,*},"
	shift 3
	for item in "$@"; do [[ $item == ${word##*,}* ]] && print -r -- "$before$item"; done
	return 0
}
t() { words=("$@"); CURRENT=$#; _cii; }
`

func quoteWords(line string) string {
	var out []string
	for _, w := range strings.Split(line, " ") {
		out = append(out, "'"+w+"'")
	}
	return strings.Join(out, " ")
}

func TestCompletionInShells(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "run.json"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, shell := range shells {
		t.Run(shell, func(t *testing.T) {
			bin, err := exec.LookPath(shell)
			if err != nil {
				t.Skip(shell + " is not installed")
			}
			script, args := completionScript(shell), []string{"-c"}
			switch shell {
			case "bash":
				script, args = script+bashHarness, []string{"--norc", "-c"}
			case "zsh":
				script, args = zshHarness+script, []string{"-f", "-c"}
			case "fish":
				args = []string{"--no-config", "-c"}
			}
			for _, tc := range completionCases {
				call := "t " + quoteWords(tc.line)
				if shell == "fish" {
					call = "complete -C '" + tc.line + "'"
				}
				cmd := exec.Command(bin, append(args, script+"\n"+call+"\n")...)
				cmd.Dir = dir
				cmd.Env = append(os.Environ(), "HOME="+dir, "XDG_CONFIG_HOME="+dir, "XDG_DATA_HOME="+dir)
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Errorf("%q: %v\n%s", tc.line, err, out)
					continue
				}
				var got []string
				for _, l := range strings.Split(string(out), "\n") {
					word, _, _ := strings.Cut(l, "\t")
					got = append(got, strings.TrimSuffix(word, "/"))
				}
				for _, w := range strings.Fields(tc.want) {
					if !slices.Contains(got, w) {
						t.Errorf("%q does not offer %s: %q", tc.line, w, got)
					}
				}
				for _, w := range strings.Fields(tc.not) {
					if slices.Contains(got, w) {
						t.Errorf("%q offers %s", tc.line, w)
					}
				}
			}
		})
	}
}

func TestFlagValuesExist(t *testing.T) {
	known := valueFlags()
	for name := range flagValues() {
		if !slices.Contains(known, name) {
			t.Errorf("completion describes values of --%s, which no command takes", name)
		}
	}
	for _, name := range []string{"iface", "timeout", "only"} {
		if !slices.Contains(known, name) {
			t.Errorf("--%s takes a value", name)
		}
	}
	if slices.Contains(known, "mask") {
		t.Error("--mask takes no value")
	}
}
