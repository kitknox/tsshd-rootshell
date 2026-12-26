/*
MIT License

Copyright (c) 2024-2026 The Trzsz SSH Authors.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
*/

package tsshd

import (
	"context"
	"sync"
	"time"
)

// wakeState lets Wake reach into a reconnect that is already under way.
type wakeState struct {
	mutex        sync.Mutex
	reconnecting bool
	attemptAt    int64 // wall clock in milliseconds, 0 between attempts
	cancel       context.CancelFunc
	forced       bool  // renew even if packets seem to be arriving
	changedAt    int64 // the latest change that the path has to prove itself after
	checking     bool
	wakeCh       chan struct{} // cuts a pause between attempts short
	aliveCh      chan struct{} // sends a heartbeat ahead of the ticker
}

func newWakeState() *wakeState {
	return &wakeState{
		wakeCh:  make(chan struct{}, 1),
		aliveCh: make(chan struct{}, 1),
	}
}

func poke(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (w *wakeState) begin() {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	w.reconnecting = true
	select {
	case <-w.wakeCh:
	default:
	}
}

func (w *wakeState) end() {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	w.reconnecting, w.attemptAt, w.cancel = false, 0, nil
}

func (w *wakeState) takeForced() bool {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	forced := w.forced
	w.forced = false
	return forced
}

// beginAttempt covers the attempt and the wait for its first heartbeat.
func (w *wakeState) beginAttempt(cancel context.CancelFunc) {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	w.attemptAt, w.cancel, w.forced = time.Now().UnixMilli(), cancel, false
}

func (w *wakeState) endAttempt() {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	w.attemptAt, w.cancel = 0, nil
}

// pause sleeps until d has passed or Wake is called.
func (w *wakeState) pause(d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-w.wakeCh:
	}
}

// Wake tells the client that its process was suspended, or with pathChanged
// that the network changed, so that it need not wait for its own timers to
// notice a dead path. A path that is still in use is kept. It returns
// without waiting for the network, and may be called from any goroutine.
func (c *SshUdpClient) Wake(pathChanged bool) {
	if c.proxyClient != nil {
		c.proxyClient.Wake(pathChanged)
	}
	if c.IsClosed() || c.activeChecker.heartbeatTimeout <= 0 {
		return
	}

	// On a slow and lossy link heartbeats can be overdue while packets still
	// arrive. After a suspension, those may have been waiting in the socket.
	server := c.clientProxy.serverChecker
	if pathChanged && !server.isTimeout() && c.clientProxy.backendConn.Load() != nil &&
		time.Since(time.UnixMilli(server.getAliveTime())) <= server.heartbeatTimeout {
		c.checkPath()
		return
	}

	w := c.wake
	w.mutex.Lock()
	// A reconnect that has succeeded lingers for a moment. What comes then is
	// about the new path.
	reconnecting := w.reconnecting && c.activeChecker.isTimeout()
	attemptAt := w.attemptAt
	w.mutex.Unlock()

	if reconnecting {
		// Changes come in bursts, so a young attempt gets a chance to
		// answer. It is still held to it: this may be the last wake.
		age := time.Since(time.UnixMilli(attemptAt))
		if attemptAt != 0 && age >= 0 && age <= max(time.Second, c.pathCheckTime()) {
			c.checkPath()
		} else {
			c.giveUpPath()
		}
		return
	}

	// Wall clock on purpose: a monotonic clock stops while the device sleeps.
	silence := time.Since(time.UnixMilli(c.activeChecker.getAliveTime()))
	if silence > c.activeChecker.heartbeatTimeout || c.clientProxy.backendConn.Load() == nil {
		c.debug("wake: renewing the transport path after %v of silence", silence)
		c.giveUpPath()
	} else if pathChanged {
		c.checkPath()
	}
}

// giveUpPath has the path renewed at once. The reconnect is the one that a
// heartbeat timeout starts, or the one already under way, starting over.
func (c *SshUdpClient) giveUpPath() {
	w := c.wake
	w.mutex.Lock()
	w.forced = true
	reconnecting, cancel := w.reconnecting, w.cancel
	w.mutex.Unlock()
	if cancel != nil {
		cancel()
	}

	if !c.activeChecker.isTimeout() {
		// Packets left in the old socket would make the path look alive.
		c.clientProxy.clearBackendConn(nil)
		c.clientProxy.serverChecker.expire()
		c.activeChecker.expire()
	}
	if reconnecting {
		poke(w.wakeCh)
	}
}

// pathCheckTime is how long an answer may take before a path is given up:
// four round trips, within limits.
func (c *SshUdpClient) pathCheckTime() time.Duration {
	var stats TransportStats
	c.protoClient.stats(&stats)
	limit := 4 * time.Duration(stats.SRTTMs) * time.Millisecond
	return min(max(limit, 500*time.Millisecond), c.activeChecker.heartbeatTimeout)
}

// checkPath asks for a sign of life, and renews the path if none comes in
// time. A call during a check has the path prove itself once more, after it.
func (c *SshUdpClient) checkPath() {
	w := c.wake
	w.mutex.Lock()
	w.changedAt = time.Now().UnixMilli()
	poke(w.aliveCh)
	start := !w.checking
	w.checking = true
	w.mutex.Unlock()
	if start {
		go c.runPathChecks()
	}
}

func (c *SshUdpClient) runPathChecks() {
	w := c.wake
	w.mutex.Lock()
	defer w.mutex.Unlock()
	defer func() { w.checking = false }()

	for {
		changedAt := w.changedAt
		w.mutex.Unlock()
		limit := c.pathCheckTime()
		// Bounded, should the clock be set back meanwhile.
		time.Sleep(min(time.Until(time.UnixMilli(changedAt).Add(limit)), limit))
		// What arrived early may have been on its way before the change.
		proven := c.activeChecker.getAliveTime() >= changedAt ||
			c.clientProxy.serverChecker.getAliveTime() > changedAt+limit.Milliseconds()/2
		w.mutex.Lock()

		if c.IsClosed() {
			return
		}
		// An attempt begun since the change is on the new network already.
		if !proven && w.attemptAt <= changedAt {
			w.mutex.Unlock()
			c.debug("wake: no answer for %v after a network change", limit)
			c.giveUpPath()
			w.mutex.Lock()
		}
		if w.changedAt == changedAt {
			return
		}
	}
}
