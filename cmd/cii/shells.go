package main

import (
	"fmt"
	"slices"
	"strings"

	"github.com/arngory/cii/internal/censor"
	"github.com/arngory/cii/internal/netx"
	"github.com/arngory/cii/internal/services"
)

type valueKind struct {
	words []string
	list  bool
	files bool
	dirs  bool
}

func flagValues() map[string]valueKind {
	file, dir := valueKind{files: true}, valueKind{dirs: true}
	groups := valueKind{words: groupNames(), list: true}
	catalogs := []string{"auto", "all", "none"}
	for _, c := range services.Catalogs {
		catalogs = append(catalogs, c.Code)
	}
	return map[string]valueKind{
		"only":      groups,
		"skip":      groups,
		"mode":      {words: append([]string{"all"}, censor.Modes...), list: true},
		"catalog":   {words: catalogs, list: true},
		"lang":      {words: []string{"auto", "en", "ru"}},
		"dns":       {words: append([]string{"system"}, netx.DNSPresetNames()...)},
		"protocol":  {words: []string{"both", "http", "https"}},
		"servers":   {words: []string{"global", "ru", "all"}},
		"config":    file,
		"svg":       file,
		"html":      file,
		"prom-file": file,
		"domains":   file,
		"data-dir":  dir,
		"disk-dir":  dir,
	}
}

func valueFlags() []string {
	var out []string
	for _, c := range commands {
		for _, f := range flagsOf(c) {
			if f.value && !slices.Contains(out, f.name) {
				out = append(out, f.name)
			}
		}
	}
	return out
}

const bashHead = `_cii_words() {
	COMPREPLY=($(compgen -W "$1" -- "$cur"))
}

_cii_list() {
	local before=""
	[[ $cur == *,* ]] && before="${cur%,*},"
	COMPREPLY=($(compgen -P "$before" -W "$1" -- "${cur##*,}"))
	compopt -o nospace 2>/dev/null
}

_cii_files() {
	compopt -o filenames 2>/dev/null
	local IFS=$'\n'
	COMPREPLY=($(compgen "$1" -- "$cur"))
}

_cii() {
	local cur="${COMP_WORDS[COMP_CWORD]}" cmd=""
	((COMP_CWORD > 1)) && [[ ${COMP_WORDS[1]} != -* ]] && cmd="${COMP_WORDS[1]}"
	COMPREPLY=()
	case "${COMP_WORDS[COMP_CWORD - 1]}" in
`

func bashCompletion() string {
	var b strings.Builder
	b.WriteString(bashHead)
	kinds := flagValues()
	for _, name := range valueFlags() {
		k, action := kinds[name], ""
		words := strings.Join(k.words, " ")
		switch {
		case k.list:
			action = fmt.Sprintf("_cii_list %q; ", words)
		case k.words != nil:
			action = fmt.Sprintf("_cii_words %q; ", words)
		case k.files:
			action = "_cii_files -f; "
		case k.dirs:
			action = "_cii_files -d; "
		}
		fmt.Fprintf(&b, "\t%s) %sreturn ;;\n", option(name), action)
	}
	b.WriteString("\tesac\n\tif [[ $cur == -* ]]; then\n\t\tcase \"$cmd\" in\n")
	for _, c := range commands[1:] {
		fmt.Fprintf(&b, "\t\t%s) _cii_words %q ;;\n", c.name, strings.Join(options(c), " "))
	}
	fmt.Fprintf(&b, "\t\t*) _cii_words %q ;;\n\t\tesac\n\t\treturn\n\tfi\n", strings.Join(options(commands[0]), " "))
	fmt.Fprintf(&b, "\tif ((COMP_CWORD == 1)); then\n\t\t_cii_words %q\n\t\treturn\n\tfi\n\tcase \"$cmd\" in\n", strings.Join(commandNames(), " "))
	for _, c := range commands {
		switch {
		case len(c.sub) > 0:
			fmt.Fprintf(&b, "\t%s) ((COMP_CWORD == 2)) && _cii_words %q ;;\n", c.name, strings.Join(c.sub, " "))
		case c.files:
			fmt.Fprintf(&b, "\t%s) _cii_files -f ;;\n", c.name)
		}
	}
	b.WriteString("\tesac\n}\ncomplete -F _cii cii\n")
	return b.String()
}

var zshEscape = strings.NewReplacer(`\`, `\\`, "'", `'\''`, ":", `\:`)

func zshItem(name, help string) string {
	return "'" + zshEscape.Replace(name) + ":" + zshEscape.Replace(help) + "'"
}

func zshFlags(c command) string {
	var parts []string
	for _, f := range flagsOf(c) {
		parts = append(parts, zshItem(option(f.name), f.usage))
	}
	return strings.Join(parts, " ")
}

const zshTail = `	esac
	if [[ ${words[CURRENT]} == -* ]]; then
		_describe -o 'flag' flags
	elif (( CURRENT == 2 )); then
		_describe 'command' commands
	elif (( ${#subs} > 0 && CURRENT == 3 )); then
		compadd -a subs
	elif [[ -n $files ]]; then
		_files
	fi
}

if [[ ${funcstack[1]} == _cii ]]; then
	_cii "$@"
else
	compdef _cii cii
fi
`

func zshCompletion() string {
	var b strings.Builder
	b.WriteString("#compdef cii\n\n_cii() {\n\tlocal -a commands flags subs\n\tlocal cmd=\"\" files=\"\"\n\tcommands=(\n")
	for _, c := range commands {
		fmt.Fprintf(&b, "\t\t%s\n", zshItem(c.name, c.help))
	}
	b.WriteString("\t)\n\t(( CURRENT > 2 )) && [[ ${words[2]} != -* ]] && cmd=${words[2]}\n\tcase ${words[CURRENT-1]} in\n")
	kinds := flagValues()
	for _, name := range valueFlags() {
		k, action := kinds[name], "_message 'value'"
		words := strings.Join(k.words, " ")
		switch {
		case k.list:
			action = "_values -s , 'value' " + words
		case k.words != nil:
			action = "compadd -- " + words
		case k.files:
			action = "_files"
		case k.dirs:
			action = "_files -/"
		}
		fmt.Fprintf(&b, "\t%s) %s; return ;;\n", option(name), action)
	}
	b.WriteString("\tesac\n\tcase $cmd in\n")
	for _, c := range commands[1:] {
		fmt.Fprintf(&b, "\t%s) flags=(%s) subs=(%s)", c.name, zshFlags(c), strings.Join(c.sub, " "))
		if c.files {
			b.WriteString(" files=1")
		}
		b.WriteString(" ;;\n")
	}
	fmt.Fprintf(&b, "\t*) flags=(%s) ;;\n", zshFlags(commands[0]))
	b.WriteString(zshTail)
	return b.String()
}

func fishQuote(s string) string {
	return "'" + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), "'", `\'`) + "'"
}

const fishHead = `function __cii_command
	set -l words (commandline -opc)
	if test (count $words) -lt 2
		test "$argv[1]" = none; or test "$argv[1]" = ip
	else if string match -q -- '-*' $words[2]
		test "$argv[1]" = ip
	else
		test "$argv[1]" = "$words[2]"
		and begin
			test (count $argv) -lt 2; or test (count $words) -eq $argv[2]
		end
	end
end

function __cii_list
	set -l token (commandline -ct | string replace -r -- '^--[a-z-]+=' '')
	set -l before (string match -r -- '^.*,' "$token")
	for word in $argv
		echo "$before$word"
	end
end

complete -c cii -f
`

func fishCompletion() string {
	var b strings.Builder
	b.WriteString(fishHead)
	for _, c := range commands {
		fmt.Fprintf(&b, "complete -c cii -n '__cii_command none' -a %s -d %s\n", c.name, fishQuote(c.help))
		if len(c.sub) > 0 {
			fmt.Fprintf(&b, "complete -c cii -n '__cii_command %s 2' -a '%s'\n", c.name, strings.Join(c.sub, " "))
		}
		if c.files {
			fmt.Fprintf(&b, "complete -c cii -n '__cii_command %s' -F\n", c.name)
		}
	}
	kinds := flagValues()
	for _, c := range commands {
		for _, f := range flagsOf(c) {
			spec := "-l " + f.name
			if len(f.name) == 1 {
				spec = "-s " + f.name
			}
			k := kinds[f.name]
			switch {
			case !f.value:
			case k.list:
				spec += " -x -a '(__cii_list " + strings.Join(k.words, " ") + ")'"
			case k.words != nil:
				spec += " -x -a '" + strings.Join(k.words, " ") + "'"
			case k.dirs:
				spec += " -x -a '(__fish_complete_directories)'"
			case k.files:
				spec += " -r -F"
			default:
				spec += " -x"
			}
			fmt.Fprintf(&b, "complete -c cii -n '__cii_command %s' %s -d %s\n", c.name, spec, fishQuote(f.usage))
		}
	}
	return b.String()
}
