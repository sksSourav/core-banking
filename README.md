# Core Banking software, version 0.1

A small, working version of the ledger core and payment flow from the book. It is one program with no outside libraries.

**Do not use it for real money.** It keeps only one copy of the data, and nobody outside this project has checked it.

## Try it in two minutes

You need [Go](https://go.dev/dl/) 1.27 or newer.

```
go build ./cmd/corebank
./corebank demo           a complete story with an audit, in the terminal
./corebank serve -demo    then open http://127.0.0.1:8080
```

On the web page, open two accounts, give them test money, and pay from one to the other.

## What works in 0.1

| Part of the book | In the software |
| --- | --- |
| Six core rules | Checked for every order; a refused order changes nothing |
| 256-byte entry, hash chain, account numbers | Exactly as in appendix B; the book's test example gives the same hashes |
| Hold, confirm, commit, complete | In one step, or as a separate hold with a time limit |
| Sent twice, paid once | The same order gives the same signed receipt |
| Corrections | Only by the receiver or the court key, up to the original amount |
| New money | Two issuer keys and a yearly limit |
| Daily fees | Two fee servers calculate the day before; both must agree |
| Proof | Signed checkpoints, a witness program, and an audit program that answers yes or no |
| Own history | Holders can read and check their own entries against the public fingerprint |
| Four logs | Kernel, os, database, application; one format, with a scanner |

## What is not in 0.1

- Copies on other servers, and safety level Global. One disk holds everything.
- More than one shard, moving an account, sub-accounts.
- The customer ring, joint accounts, guardians, lost-key recovery, closing an account.
- Freezes and the living allowance.
- Changing the fee table, the 90-day notice, the fee reserve.
- Invoices, taxes, currency exchange, open servers.
- AI tools. The audit and the log scanner are fixed programs. With `-json` they write reports that an AI tool can read later.
- Encryption of the connection and a limit on requests per customer.

## Where it differs from the book

1. **The log keeps every signed order,** not only the entries. This lets an auditor prove that each debit was signed. It costs space: about 880 bytes per payment instead of 512.
2. **All daily fees go to one fee account.** The book gives each account its own fee sub-account.
3. **A correction has no fee.** Otherwise a full refund could fail because of the fee.
4. **Own log instead of TigerBeetle.** The core and its log are about 1,000 lines, so one person can read them.
5. **Witnesses keep their own copy of the checkpoints** and raise an alarm if history changes. They do not sign yet, so the "five of seven" rule is missing.

## Measured speed

`corebank bench` measures your own computer. These are two runs with 200,000 payments between 10,000 accounts, on a rented virtual server: 4 processor cores, Intel Xeon 2.8 GHz, Linux, one virtual disk.

| Test | Result |
| --- | --- |
| Ledger core in memory, one processor core | 309,000 to 329,000 payments per second |
| The same, when everyone pays one shop | 356,000 to 361,000 per second |
| Core with the permanent log, saved to disk | 145,000 to 147,000 per second |
| Checking signatures, one processor core | about 14,000 per second |
| Complete server, all four cores | 23,000 to 25,000 per second |
| Through HTTP, with the client on the same computer | about 8,700 per second |
| One payment on an idle server | about 0.4 milliseconds |
| Audit, with every signature | 74,000 to 86,000 entries per second |
| Processor time per payment | 0.14 to 0.15 milliseconds |

Checking signatures is the slowest part, not the ledger. It can be spread over many servers. Energy was not measured, because a virtual server cannot see its own power use. Copies to other servers will make each payment slower.

## Tests

`go test ./...` runs all of them in about ten seconds.

- 150,000 random steps, compared with a second, simple ledger after each step.
- The program is killed 25 times while payments run. Every payment with a receipt must still be there.
- The log is cut at every byte, and every byte is changed.
- The disk fails during a write.
- A dishonest operator changes a payment, leaves one out, creates secret money, or takes a fee that is too high. The audit must notice each one. A payment that was left out shows only with a receipt or a witness.

Not tested: a real power cut, many days of running, and Windows or macOS. The programs for those systems were built but not started.

## Known limits

- All account data and transaction numbers stay in memory, so memory grows with history.
- A restart reads the whole history again, at about 250,000 entries per second.
- If the last batch on the disk is damaged before a checkpoint covers it, it looks like a crash. It is set aside in a file and the server warns. Checkpoints come every 10 seconds.
- `init` puts all six keys in one folder. In real use they belong to different people.

## A full system by hand

```
corebank init -data bank
corebank serve -data bank
corebank wallet open -wallet anna.json
corebank wallet open -wallet ravi.json -zone 1
corebank issue -data bank -to ANNAS_NUMBER -amount 100
corebank wallet pay -wallet anna.json -to RAVIS_NUMBER -amount 12.50 -receipt receipt.json
corebank wallet statement -wallet anna.json
corebank witness -file witness.jsonl

corebank fees -data bank -key bank/keys/fee1.key       the next day
corebank fees -data bank -key bank/keys/fee2.key
corebank audit -data bank -witness witness.jsonl -receipt receipt.json
```

Kernel and OS logs come from Linux:

```
journalctl -k -o json | corebank import-log -log kernel -dir bank/logs
journalctl -o json    | corebank import-log -log os -dir bank/logs
corebank scan-logs -dir bank/logs
```

## Where to read the code

| Folder | What it holds |
| --- | --- |
| `internal/format` | Byte layouts: entry, order, checkpoint, receipt |
| `internal/ledger` | Ring 0: the rules and the balances |
| `internal/store` | The permanent log |
| `internal/node` | One shard: decide, save, answer, checkpoint |
| `internal/audit` | The audit program; it does not use the ledger code |
| `internal/fees` | The fee calculation |
| `internal/logs` | The four logs and the scanner |
| `internal/api`, `internal/client`, `internal/auth` | Web interface, client, signatures |
| `internal/e2e` | Tests of everything together |

## Help and license

Ideas, questions and code are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). Please report security problems as [SECURITY.md](SECURITY.md) says, not in public.

The license is the GNU Affero General Public License, version 3 or later ([LICENSE](LICENSE)). You may use, change and share the software. If you change it and let other people use it over a network, you must offer them your changed code.
