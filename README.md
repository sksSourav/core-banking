# Twolines

**An open source bank core that anyone can check. Try to lose one cent.**

[![Five bank servers in a web page](docs/demo.gif)](https://skssourav.github.io/Hello-apps/Hello-Core-Banking/)

**[Open the demo in your browser](https://skssourav.github.io/Hello-apps/Hello-Core-Banking/)** and switch off the servers while people pay. The five servers in the page are the real program, not an animation.

A payment is two lines in a book: one minus and one plus. Writing two lines costs almost nothing, so paying should cost almost nothing. That is where the name comes from. This project builds the bank core for that: a ledger that only grows, on several servers, with an audit that everyone can run again.

- **The ledger only grows.** Every line holds the fingerprint of the line before it, so a changed line shows.
- **A receipt means that at least three of five servers have saved the payment.** Two can burn down.
- **Every order is signed by its owner.** The bank cannot spend your money, and the audit shows it if somebody tries.
- **Small enough to read.** The core uses only the Go standard library.

> **This is version 0.4, for testing. Do not use it for real money.** Nobody outside this project has checked it. An AI, Claude, wrote most of the code and tests, directed by the maintainer. That is one more reason why we want your eyes on it.

## Help us

- **[Lose or create one cent](CHALLENGE.md).** Break one of our five promises, and your name goes here.
- **[Take a small first task](../../issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22).** Each one says where to look and when it is done.
- **[Read the book](https://github.com/sksSourav/core-banking-book)** and correct it. It explains why this project exists, and you need no code.
- **[Other ways to help](CONTRIBUTING.md),** also without code and in five minutes.

## Try it on your computer

You need [Go](https://go.dev/dl/) 1.27 or newer.

```
git clone https://github.com/sksSourav/core-banking
cd core-banking
go build ./cmd/corebank
./corebank demo           a complete story with an audit, in the terminal
./corebank demo-copies    five servers crash one after the other; payments go on
./corebank serve -demo    then open http://127.0.0.1:8080

go build ./cmd/corebank-customers
./corebank-customers demo    a couple, a river with a guardian, and a person who is forgotten
```

On the web page, open two accounts, give them test money, and pay from one to the other.

The core is one program, `corebank`. The customer layer is a second program, and it uses SQLite. The design comes from [a free book in simple English](https://github.com/sksSourav/core-banking-book).

## The core database

It is made for one job, so it can do that job fast and cannot do anything else. A data folder holds four parts:

| Part | Folder | How it works |
| --- | --- | --- |
| Ledger | `ledger` | Every entry, in files that only grow. A file is sealed at 1 GB and never written again. |
| Proof | `ledger`, beside the entries | The signature of every order, so an auditor can check who asked for each debit. |
| Accounts | memory and `snapshots` | One small record for each account. A signed snapshot goes to disk every five minutes. |
| Number index | `index` | Finds any old transaction number on disk. |

- **The ledger files are the only truth.** You can delete `snapshots` and `index`; the server builds them again.
- **No SQL, no change, no delete.** The core offers a few fixed requests: send an order, read an account, read its entries, read a checkpoint.
- **A number is used only once, forever.** Each transaction number has its time inside and must be used within 10 minutes. After that the core refuses it as new, so it can forget it. The index still finds it, so a late repeat gets its first receipt.
- **A quick start trusts the signed snapshot.** It does not read old files again. `corebank serve -full` and `corebank audit` read everything.

Data folders of version 0.1 cannot be opened any more. All versions are for testing only.

## Copies on five servers

A system can run on one server, or on 3, 5 or 7 servers that all hold the whole ledger. We describe five.

- **One server leads.** It puts the payments in a row and sends each batch to the others.
- **A receipt means that at least three servers have saved the payment.** Two servers can burn down and nothing is lost.
- **Every server checks for itself.** Before it saves a batch, it carries out each order again. If one byte differs, it does not save the batch and stops. It does not check the signatures again; the audit does.
- **When the leader fails, the others choose a new one.** This takes about one to two seconds. The phone sends the same order again and is paid once. Any server accepts requests and passes them to the leader.
- **With only two servers left, everything stops.** No receipt is better than a wrong one.
- **Nobody sees old balances.** A leader that cannot reach the others stops answering before they can choose a new one.
- **A server whose clock is more than 5 seconds wrong cannot lead.**
- **A damaged copy does not start.** `corebank rebuild` moves its files aside, and it gets the whole ledger again from the others. It does not vote until it has everything.

The servers talk over TLS 1.3, and each one must prove that it has the key in `copies.json`. The method is Raft, by Diego Ongaro and John Ousterhout (2014). Because our batches are chained by hashes, comparing one hash is enough to see that two servers have the same history.

```
corebank init -data bank -copies 5 -addresses 10.0.1.1:9100,10.0.2.1:9100,10.0.3.1:9100,10.0.4.1:9100,10.0.5.1:9100
```

This makes the folders `bank/server-1` to `bank/server-5`. Move each to its own server and start it there with `corebank serve -data server-1`. Without `-addresses` all five run on your computer. The programs for people accept several servers: `-url http://a:8080,http://b:8080`.

## The customer layer

The core knows only account numbers and keys. The program `corebank-customers` knows who owns which account. It is ring 1 of the book.

- **Four kinds of customers:** a person, an organisation, a group such as a couple, and a protected being such as a child, an animal or a river. Only a person has a key. The others act through people.
- **One account has exactly one customer,** and this never changes. When a new person joins a couple, the account number stays the same.
- **Nobody is added without their yes.** A person is invited and accepts. Only a court can choose another guardian.
- **It has its own ledger.** Each line says that an account got a customer, or that other people may act now. SQLite refuses to change or delete a line.
- **The core holds a mark for each line:** an entry with the amount zero and a fingerprint. The fingerprint has a secret random part, so nobody can guess the customer from it. `corebank-customers audit` compares both ledgers, and changing one of them is not enough to hide anything.
- **A person can be forgotten.** Names are encrypted, with one key for each person. To forget a person we delete the encrypted name, its key and the person's public key. The ledger lines stay, but the customer number in them leads to nobody.
- **Nothing gets lost between the layers.** This layer saves an order before it sends it. If the core does not answer, the order waits and is sent again, and the core carries it out only once.

It keeps three SQLite files: `customers.sqlite` (the ledger, without names), `people.sqlite` (encrypted names) and `keys.sqlite` (their keys). Do not keep backups of the last one with backups of the second one, or forgetting does not work.

```
corebank-customers serve -data customers -key bank/keys/customers.key     beside "corebank serve -data bank"
corebank-customers me register -name "Anna"
corebank-customers me open -wallet anna.json        then use "corebank wallet" with this file
corebank-customers me show
corebank-customers audit -data customers -core-data bank
```

**What it cannot do yet:**

- The core still checks only the key of the account. So the rules for who may act count for this layer, but whoever has the wallet file can pay. When somebody leaves a group, this does not take the key from them.
- A rule that all members must agree, a replacement for a lost key, freezes, and closing or moving an account.
- It runs on one server. The core runs on several, but this layer has no copies yet.
- The connection is plain HTTP, so it listens only on your own computer unless you change this. Put an encrypted connection in front of it.
- There is no limit on requests, and nobody checks that a name is real or that a person registers only once.
- Accounts can still be opened directly at the core. They have no customer, and the audit counts them.

## What works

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
| Customers | Persons, organisations, groups and protected beings; guardians; forgetting; a second ledger with marks in the core |
| Four logs | Kernel, os, database, application; one format, with a scanner |

## What is not in it yet

- The two copies abroad, and safety level Global. An order with this level is refused.
- Adding or replacing a server while the system runs. The list of servers is fixed at the start.
- More than one shard, moving an account, sub-accounts.
- Payments that a group, an organisation or a guardian signs together, lost-key recovery, closing an account.
- Freezes and the living allowance.
- Changing the fee table, the 90-day notice, the fee reserve.
- Invoices, taxes, currency exchange, open servers.
- AI tools. The audit and the log scanner are fixed programs. With `-json` they write reports that an AI tool can read later.
- Encryption of the connection between people and a server, and a limit on requests per customer.

## Where it differs from the book

1. **The log keeps every signed order,** not only the entries. This lets an auditor prove that each debit was signed. It costs space: about 630 bytes per payment instead of 512.
2. **All daily fees go to one fee account.** The book gives each account its own fee sub-account.
3. **A correction has no fee.** Otherwise a full refund could fail because of the fee.
4. **Own log instead of TigerBeetle.** The core, its files and its index are about 4,000 lines, so one person can read them.
5. **The customer layer writes its marks with its own key.** This is the seventh key of the system, and it can do nothing else.
6. **All servers have the operator key,** because each one signs the same checkpoints. In real use this key belongs in special hardware.
7. **Witnesses keep their own copy of the checkpoints** and raise an alarm if history changes. They do not sign yet, so the "five of seven" rule is missing.

## Measured speed

`corebank bench` measures your own computer. This table shows three runs of version 0.2 and two of version 0.1, all on the same rented virtual server: 4 processor cores, Intel Xeon 2.3 GHz with built-in hashing, Linux, one virtual disk. Each run had 200,000 payments between 10,000 accounts.

| Test | Version 0.1 | Version 0.2 |
| --- | --- | --- |
| Core with the permanent log, saved to disk, one processor core | 455,000 to 458,000 payments per second | 569,000 to 579,000 |
| Complete server, all four cores | 44,000 to 50,000 per second | 54,000 to 58,000 |
| Through HTTP, client on the same computer | 16,000 to 18,000 per second | 22,000 to 23,000 |
| Checking signatures, one processor core | about 25,000 per second | about 25,000 |
| Audit, with every signature | 160,000 to 170,000 entries per second | 133,000 to 172,000 |
| Space for one payment | 881 bytes | 627 bytes |
| Restart after the test | reads everything | about 0.5 seconds |

An older server without built-in hashing (Intel Xeon 2.8 GHz) reached about 145,000 payments per second in the first test with version 0.1. So the processor matters a lot.

A snapshot of one million accounts stops payments for about 17 milliseconds.

Checking signatures is the slowest part, not the ledger. It can be spread over many servers. Energy was not measured, because a virtual server cannot see its own power use.

Five servers, measured with version 0.3 and `corebank bench -copies 5`. All five ran on the same small virtual server and shared its four cores and its disk, so five real servers should be faster. One server alone reached about 46,000 payments per second on that day.

| Test | No distance | 20 milliseconds to the other servers and back |
| --- | --- | --- |
| Payments per second, 2,000 waiting at the same time | 30,000 to 31,000 | 21,000 |
| Payments per second, 8,000 waiting at the same time | not measured | 31,000 |
| Time for one payment when nothing else happens | 0.5 to 0.6 milliseconds | 22 milliseconds |
| The leader crashes: time until the next payment | 1.2 to 1.3 seconds | 1.3 to 1.6 seconds |

The customer layer opens about 600 accounts per second on the same server, with the marks. Ordinary payments do not go through it.

The distance was simulated by waiting. We have not tested with servers in different cities.

## Tests

`go test ./...` runs all of them in about a minute.

- 150,000 random steps, compared with a second, simple ledger after each step.
- The program is killed 25 times while payments run. Every payment with a receipt must still be there.
- Five servers for 25 seconds while messages get lost, come late or twice, servers are cut off, and one, two or all five lose their power at the same moment. Whatever was not saved to disk is really thrown away. Every receipt must hold, nobody may read an old balance, and at the end all ledgers must be the same, byte for byte.
- A server gives only one vote, also after a crash. A leader with a wrong clock or a wrong result is refused. A stranger without a key cannot connect.
- Two days of payments and holds with small files, clean stops, crashes, and lost or damaged snapshots and indexes. Every order is sent again at the end and must get its first receipt.
- 90 accounts are opened while answers between the customer layer and the core get lost, marks grow too old, and the layer restarts. Each account must have one customer, and each line exactly one mark.
- A person is forgotten. The name, its key and the public key must be in no file any more.
- The customer ledger is changed in six ways, also with correct new hashes. The check must notice each one.
- The log is cut at every byte, and every byte is changed.
- The disk fails during a write.
- A dishonest operator changes a payment, leaves one out, creates secret money, or takes a fee that is too high. The audit must notice each one. A payment that was left out shows only with a receipt or a witness.

The tests run on Linux, Windows and macOS. Not tested: a real power cut, many days of running, and servers far apart.

## Known limits

- All accounts stay in memory, about 110 bytes each on disk and somewhat more in memory. Transaction numbers stay for about 16 minutes.
- The audit program still keeps every transaction number in memory, so it needs a large computer for a long history.
- The fee program reads the whole ledger for each day.
- If the last batch on the disk is damaged before a checkpoint covers it, it looks like a crash. It is set aside in a file and the server warns. Checkpoints come every 10 seconds.
- If the leader changes between the two fee servers, the first one must run again.
- `init` puts all seven keys in one folder. In real use they belong to different people.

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
| `internal/store` | The ledger files |
| `internal/index` | The number index on disk |
| `internal/node` | One copy of a shard: decide, save, answer, checkpoint, snapshot. `copies.go` lets the servers agree |
| `internal/copies` | The connection between the servers, and their folders |
| `internal/audit` | The audit program; it does not use the ledger code |
| `internal/fees` | The fee calculation |
| `internal/customers`, `cmd/corebank-customers` | The customer layer; the only part with an outside library |
| `cmd/corebank-web` | The demo in the browser: five servers with a pretended disk and network |
| `internal/logs` | The four logs and the scanner |
| `internal/api`, `internal/client`, `internal/auth` | Web interface, client, signatures |
| `internal/e2e` | Tests of everything together |

## Help and license

Ideas, questions and code are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). Please report security problems as [SECURITY.md](SECURITY.md) says, not in public.

The license is the GNU Affero General Public License, version 3 or later ([LICENSE](LICENSE)). You may use, change and share the software. If you change it and let other people use it over a network, you must offer them your changed code.
