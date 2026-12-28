# Lose or create one cent

We say that this software does not lose money. Please prove us wrong.

## Five promises

1. A payment with a receipt is never lost, as long as three of the five servers keep their disks.
2. One order is never paid twice, however often it is sent.
3. No money comes from nothing or disappears. All accounts always add up to zero.
4. No money leaves an account without the signature of its owner or, for a correction, of the receiver or the court.
5. The audit never says YES about a ledger that breaks these rules.

Break one of them with the real code, and you have won.

## What you may use

- Crashes and power cuts at any moment, also of all five servers together
- Damaged, full or failing disks
- Networks that lose, delay, repeat or cut messages
- Wrong clocks
- Customers who send anything at all
- For promise 5: a dishonest operator who has the operator key and changes the files as they like

## What does not count

These limits are known. Ideas to remove them are very welcome, as an issue.

- **A dishonest server inside the group.** The five servers trust each other's programs. A changed server that takes part in the group can break promises 1 to 4. Finding this afterwards is the work of the audit, the receipts and the witnesses.
- **A payment that a dishonest operator leaves out,** when nobody shows a receipt or a witness file to the audit. The ledger alone cannot show it.
- **Stolen keys.** Whoever has the key of an account is its owner for this software.
- **Stopping the bank.** With fewer than three servers it stops on purpose, and there is no limit on requests yet.
- **Real servers of other people.** Test only on your own computer.

## How to begin

Play with the five servers [in your browser](https://skssourav.github.io/Hello-apps/Hello-Core-Banking/). Then get the code:

```
go build ./cmd/corebank
./corebank demo-copies
go test ./internal/e2e -run TestCopies -v
```

`internal/e2e/copies_test.go` holds a network and disks that fail on purpose. It is the quickest place to try an attack. The rules for money are in `internal/ledger`, and the audit is in `internal/audit`.

## What you get

- Your name and what you found, in the table below and in the README, if you want that.
- Your attack becomes a test, so the mistake can never come back.
- No prize money. This project has none.

Send it with the form [I lost or created one cent](../../issues/new?template=3-one-cent.yml). If a stranger could use it against a running system, report it in private first, as [SECURITY.md](SECURITY.md) says.

## Found so far

| Who | What | Version |
| --- | --- | --- |
| Nobody yet | | |
