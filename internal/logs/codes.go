package logs

// Codes is the public list of log codes. A code never changes its meaning.
// Codes K1001-K1006, O1001-O1006, D2001-D2006 and A3001-A3006 are the suggested
// events of book appendix E; the others were needed by version 0.1. A code
// marked "not in 0.1" is on the list but no part of 0.1 writes it yet.
var Codes = map[string]string{
	"K1000": "other kernel message",
	"K1001": "disk is slow",
	"K1002": "memory error",
	"K1003": "disk could not read or write",
	"K1004": "network card lost its link",
	"K1005": "machine is too hot",
	"K1006": "machine started",
	"K1007": "out of memory, a program was stopped",
	"K1008": "a program crashed",
	"K1009": "other kernel warning or error",

	"O1000": "other operating system message",
	"O1001": "a program started again or failed",
	"O1002": "the clock is wrong",
	"O1003": "a person or program logged in",
	"O1004": "a login was refused",
	"O1005": "a program file or setting changed", // not in 0.1
	"O1006": "disk is 80% full",                  // not in 0.1
	"O1009": "other operating system warning or error",

	"D2001": "a copy is behind",
	"D2002": "a hash does not match; the server does not start",
	"D2003": "debits and credits are not equal", // not in 0.1: the audit reports it
	"D2004": "a new server leads the shard",
	"D2005": "a hold is older than its limit", // not in 0.1: holds end by themselves
	"D2006": "a checkpoint was signed",
	"D2007": "database opened",
	"D2008": "database closed",
	"D2009": "an unconfirmed last write was set aside after a crash",
	"D2010": "disk write failed; the server stops accepting orders",
	"D2011": "a checkpoint could not be written",
	"D2012": "a batch took over one second to save",
	"D2013": "a stored entry could not be read",
	"D2014": "a snapshot could not be used; more of the ledger was read instead",
	"D2015": "a snapshot or an index file could not be written",
	"D2016": "a snapshot was written",
	"D2017": "the leader cannot reach enough copies and stops leading",
	"D2018": "batches that were never confirmed were removed from this copy",
	"D2019": "the clock of another server is wrong, or ours is; it cannot lead this copy",
	"D2020": "the leader's batch gives a different result here; this copy stops",
	"D2021": "a copy has a different history and is left out",

	"A3001": "a request was refused",
	"A3002": "answers are slow", // not in 0.1
	"A3003": "a signature is wrong",
	"A3004": "the same transaction number came twice",
	"A3005": "too many requests are waiting",
	"A3006": "the daily fee run did not finish",
	"A3007": "server started",
	"A3008": "server stopped",
	"A3009": "demonstration mode is on; anyone can get test money",
	"A3010": "a request could not be read",
	"A3011": "the two fee servers got different results; nothing was posted",
	"A3012": "internal error in the server",
	"A3013": "the customer layer cannot reach the core; its orders wait",
	"A3014": "the core refused a mark of the customer layer",
}
