# Agent Instructions

This project uses **bd** (beads) for issue tracking. Run `bd prime` for full workflow context.

## Project Overview

Single-file IRC server in Go implementing RFC 1459, RFC 2812, and IRCv3 extensions. Design philosophy: minimal, no dependencies beyond stdlib.

## Build & Test

```bash
go build -o ircd            # Build
go test -race ./...         # Test with race detector
./ircd                      # Run (default :6667)
```

## Architecture

- `main.go` - Core IRC server (~1700 lines, split threshold ~2k)
- `chathistory.go` - IRCv3 CHATHISTORY extension
- `discovery.go` - Service discovery for federation
- `federation.go` - Server-to-server federation
- `identity.go` - Identity/auth handling
- `ircv3.go` - IRCv3 capability negotiation
- `peer.go` - Peer connection management
- `s2s.go` - Server-to-server protocol

## Concurrency Model

Three mutexes with implicit ordering: `Server.mu` → `Channel.mu` → `Client.mu`

Fields set once during registration (`user`, `hostname`) are immutable after; no lock needed for reads. The unlock-relock pattern in `handleChannelMode` is intentional deadlock avoidance.

## Conventions

- Use `crypto/subtle.ConstantTimeCompare` for password/secret comparisons
- Check all error returns (errcheck-clean)
- Hold locks for the minimum scope; copy data out rather than sending under lock
- No external dependencies; stdlib only

## Non-Interactive Shell Commands

**ALWAYS use non-interactive flags** to avoid hanging on prompts:

```bash
cp -f source dest           # NOT: cp source dest
mv -f source dest           # NOT: mv source dest
rm -f file                  # NOT: rm file
rm -rf directory            # NOT: rm -r directory
```

## Beads Issue Tracker

```bash
bd ready              # Find available work
bd show <id>          # View issue details
bd update <id> --claim  # Claim work
bd close <id>         # Complete work
```

### Rules

- Use `bd` for ALL task tracking — do NOT use TodoWrite, TaskCreate, or markdown TODO lists
- Run `bd prime` for detailed command reference and session close protocol
- Use `bd remember` for persistent knowledge — do NOT use MEMORY.md files

**Architecture in one line:** issues are stored in a local Dolt DB; `.beads/issues.jsonl` is a passive export.

## Session Completion

1. **File issues for remaining work** - Create beads for anything that needs follow-up
2. **Run quality gates** - `go build`, `go test -race ./...`
3. **Update issue status** - Close finished work
4. **Handle git by profile**: Conservative (default) reports `git status` and waits for approval
5. **Hand off** - Summarize changes, validation, issue status

**Critical:** Do not commit or push without explicit user approval.
