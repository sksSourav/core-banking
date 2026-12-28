# How to help Twolines

You do not have to know banking, and you do not have to be an expert.

| You have | You can do |
| --- | --- |
| 5 minutes | Break the bank [in your browser](https://skssourav.github.io/Hello-apps/Hello-Core-Banking/) and tell us what was strange or unclear |
| 30 minutes | Read one file and open an issue for anything you do not understand. Unclear code is a mistake too |
| An hour | Read a chapter of [the book](https://github.com/sksSourav/core-banking-book) and send a correction |
| One evening | Take a [good first issue](../../issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22). Each one names the files and says when it is done |
| A weekend | Try to [lose or create one cent](CHALLENGE.md) |
| A server, a phone or a power meter | Measure something that we could not measure. See the issues with the label "measure" |

## Your first change

1. Write in the issue that you would like to do it. You do not have to wait for an answer.
2. Install [Go](https://go.dev/dl/) 1.27 or newer. Nothing else is needed.
3. Copy the repository with the **Fork** button, and make a branch.
4. Change the code, then run `gofmt -l .` and `go test ./...`. The tests take about a minute.
5. Open a pull request. Say in simple words what changes and why.

A half-finished pull request is welcome. Mark it as a draft and ask your question there.

**New ideas:** open an issue first, before you write much code. We can then agree on it.

**AI tools:** you may use them, and we do too. But you must understand what you send and be able to explain it. Say in the pull request which part an AI wrote.

## Where to begin reading

1. `internal/format/entry.go`: what one line of the ledger looks like.
2. `internal/ledger/ledger.go`: all rules for money. It has no disk and no network, so it is easy to test.
3. `internal/node/node.go`: how an order becomes a receipt.
4. `internal/e2e`: how we try to break it.

## Rules for code

1. `gofmt` and `go test ./...` must pass.
2. A bug fix needs a test that fails without the fix.
3. The core (`internal/ledger`, `internal/store`, `internal/format`, `internal/node`, `internal/copies`) uses only the Go standard library. The customer layer also uses `modernc.org/sqlite`, which is SQLite in plain Go.
4. The core never gets a way to change or delete an entry.
5. The audit program does not use the ledger code. It must work everything out on its own.
6. A mistake in the money rules is fixed before anything new is built.
7. Logs never hold names, account numbers, balances, keys or text typed by a user.

You keep the copyright of your work, and you share it under the license of this project (AGPL, version 3 or later).
