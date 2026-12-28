package node

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	. "corebank/internal/format"
	"corebank/internal/logs"
)

// ReadCheckpoints reads a checkpoint file and checks its chain and signatures.
// good is the length of the part that is whole.
func ReadCheckpoints(r io.Reader, operator Hash) (cps []Checkpoint, good int64, err error) {
	br := bufio.NewReader(r)
	var prev Hash
	for {
		b, err := br.ReadBytes('\n')
		if err == io.EOF {
			return cps, good, nil // a line without an end was cut off by a crash
		}
		if err != nil {
			return nil, 0, err
		}
		var c Checkpoint
		if json.Unmarshal(b, &c) != nil {
			return nil, 0, errors.New("a checkpoint cannot be read")
		}
		if c.Number != uint64(len(cps))+1 || c.Previous != prev || (operator != Hash{} && !c.SignedBy(operator)) ||
			(len(cps) > 0 && c.Batch <= cps[len(cps)-1].Batch) {
			return nil, 0, errors.New("the checkpoints are not one unbroken, signed chain")
		}
		cps, prev, good = append(cps, c), c.Hash(), good+int64(len(b))
	}
}

func (n *Node) openCheckpoints() ([]Checkpoint, error) {
	f, err := os.OpenFile(CheckpointPath(n.dir), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	n.cpFile = f
	cps, good, err := ReadCheckpoints(f, Public(n.key))
	if err != nil {
		return nil, err
	}
	if err := f.Truncate(good); err != nil {
		return nil, err
	}
	_, err = f.Seek(good, io.SeekStart)
	return cps, err
}

// seal copies the account positions and makes a checkpoint in the background,
// so that payments do not wait for it. Only the deciding goroutine calls it.
func (n *Node) seal(wait bool) {
	n.lastSeal = time.Now()
	if n.cpFailed.Load() {
		return
	}
	head := n.log.Head()
	seq, hash := head.Seq, head.Hash
	if last := n.sealed.Load(); !wait && last != nil && last.Batch == seq {
		return
	}
	if wait {
		<-n.sealing
	} else {
		select {
		case <-n.sealing:
		default:
			return // the one before is still being made
		}
	}
	last := n.sealed.Load()
	if last != nil && last.Batch == seq {
		n.sealing <- struct{}{}
		return
	}
	s := &Sealed{Checkpoint: Checkpoint{Shard: Shard, Number: 1, UTCms: n.now, Batch: seq, BatchHash: hash}}
	if last != nil {
		s.Number, s.Previous = last.Number+1, last.Checkpoint.Hash()
	}
	leaves := n.core.Leaves()
	work := func() {
		defer func() { n.sealing <- struct{}{} }()
		s.Tree = NewTree(leaves)
		s.Root = s.Tree.Root()
		s.Sign(n.key)
		b, _ := json.Marshal(s.Checkpoint)
		_, err := n.cpFile.Write(append(b, '\n'))
		if err == nil {
			err = n.cpFile.Sync()
		}
		if err != nil {
			n.cpFailed.Store(true) // the file may end in half a line; a restart repairs it
			n.opt.Log.Write(logs.Critical, "D2011", "", nil)
			return
		}
		n.sealed.Store(s)
		n.opt.Log.Write(logs.Info, "D2006", "", map[string]any{"number": s.Number, "batch": s.Batch, "accounts": len(leaves)})
	}
	if wait {
		work()
	} else {
		go work()
	}
}

// Sealed gives the newest checkpoint.
func (n *Node) Sealed() *Sealed { return n.sealed.Load() }

// Checkpoints gives up to limit checkpoints, starting at number from.
func (n *Node) Checkpoints(from uint64, limit int) ([]Checkpoint, error) {
	f, err := os.Open(CheckpointPath(n.dir))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	cps, _, err := ReadCheckpoints(f, Hash{})
	if err != nil {
		return nil, err
	}
	from = max(from, 1)
	if from > uint64(len(cps)) {
		return []Checkpoint{}, nil
	}
	cps = cps[from-1:]
	return cps[:min(limit, len(cps))], nil
}
