# How to help

- **You found a mistake:** open an issue. Say what you did, what happened, and what you expected.
- **You have an idea:** open an issue first, before you write code. We can then agree on it.
- **You want to change code:** make a branch, change it, and open a pull request. Say in simple words what changes and why.

## Rules for code

1. `gofmt` and `go test ./...` must pass.
2. A bug fix needs a test that fails without the fix.
3. The core (`internal/ledger`, `internal/store`, `internal/format`, `internal/node`, `internal/copies`) uses only the Go standard library. The customer layer also uses `modernc.org/sqlite`, which is SQLite in plain Go.
4. The core never gets a way to change or delete an entry.
5. The audit program does not use the ledger code. It must work everything out on its own.
6. Logs never hold names, account numbers, balances, keys or text typed by a user.

You keep the copyright of your work, and you share it under the license of this project (AGPL, version 3 or later).
