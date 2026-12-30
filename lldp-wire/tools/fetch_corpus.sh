#!/bin/bash
# Download the LLDP captures listed in testdata/SOURCES.txt, and each project's licence, into
# testdata/. Git ignores them. The commits are fixed, because the reviewed digest in
# tests/corpus.rs depends on the exact files. Needs curl and gunzip.
set -euo pipefail
cd "$(dirname "$0")/../testdata"
fetch() { curl -fsSL --retry 5 "https://raw.githubusercontent.com/$repo/$commit/$1" -o "$2"; }
while read -r first second third licence _; do
  case $first in
    '' | '#'*) ;;
    */*) # a file of the project named above it
      fetch "$first" "$dir/$(basename "$first")"
      case $first in *.gz) gunzip -f "$dir/$(basename "$first")" ;; esac ;;
    *) # a project
      dir=$first repo=$second commit=$third
      mkdir -p "$dir"
      fetch "$licence" "LICENSE-$dir" ;;
  esac
done < SOURCES.txt
