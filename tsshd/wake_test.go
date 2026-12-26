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
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// roamingRelay hides the client's address changes from a server that knows
// a single peer, and counts them: every renewed path is a new flow.
type roamingRelay struct {
	front net.PacketConn
	back  net.Conn
	mutex sync.Mutex
	flows map[string]bool // whether the flow still passes packets
	last  net.Addr
	muted atomic.Bool
}

func newRoamingRelay(t *testing.T, serverAddr string) *roamingRelay {
	t.Helper()
	back, err := net.Dial("udp", serverAddr)
	require.NoError(t, err)
	r := &roamingRelay{front: listenRandomUDP(t), back: back, flows: make(map[string]bool)}
	t.Cleanup(func() { _, _ = r.front.Close(), r.back.Close() })

	go func() {
		buf := make([]byte, 0xffff)
		for {
			n, addr, err := r.front.ReadFrom(buf)
			if err != nil {
				return
			}
			r.mutex.Lock()
			alive, known := r.flows[addr.String()]
			if !known {
				alive = true
				r.flows[addr.String()] = true
			}
			if alive {
				r.last = addr
			}
			r.mutex.Unlock()
			if alive && !r.muted.Load() {
				_, _ = r.back.Write(buf[:n])
			}
		}
	}()
	go func() {
		buf := make([]byte, 0xffff)
		for {
			n, err := r.back.Read(buf)
			if err != nil {
				return
			}
			r.mutex.Lock()
			addr := r.last
			alive := addr != nil && r.flows[addr.String()]
			r.mutex.Unlock()
			if alive && !r.muted.Load() {
				_, _ = r.front.WriteTo(buf[:n], addr)
			}
		}
	}()
	return r
}

func (r *roamingRelay) count() int {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	return len(r.flows)
}

// killFlows drops everything on the existing flows; new ones work.
func (r *roamingRelay) killFlows() {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	for addr := range r.flows {
		r.flows[addr] = false
	}
}

// forEachWakeMode runs fn with a client that sends no heartbeat unless it is
// asked to, and whose own timers are too slow to explain a reconnect.
func forEachWakeMode(t *testing.T, customize func(*UdpClientOptions),
	fn func(t *testing.T, client *SshUdpClient, relay *roamingRelay)) {
	for _, mode := range []string{kUdpModeQUIC, kUdpModeKCP} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			opts, _ := newStartupServer(t, mode, func(stream Stream) error {
				_ = stream.SetDeadline(time.Time{})
				if _, err := recvCommand(stream); err != nil {
					return err
				}
				if err := sendSuccess(stream); err != nil {
					return err
				}
				var msg busMessage
				if err := recvMessage(stream, &msg); err != nil {
					return err
				}
				if err := sendResponse(stream, &busResponse{NextSessionID: 1}); err != nil {
					return err
				}
				for {
					command, err := recvCommand(stream)
					if err != nil {
						return err
					}
					if command != "alive" { // KCP asks for a rekey at first
						var ignored map[string]any
						if err := recvMessage(stream, &ignored); err != nil {
							return err
						}
						continue
					}
					var alive aliveMessage
					if err := recvMessage(stream, &alive); err != nil {
						return err
					}
					if err := sendCommandAndMessage(stream, "alive", alive); err != nil {
						return err
					}
				}
			})
			relay := newRoamingRelay(t, opts.TsshdAddr)
			opts.TsshdAddr = relay.front.LocalAddr().String()
			opts.ConnectTimeout = 20 * time.Second
			opts.HeartbeatTimeout = 15 * time.Second
			opts.IntervalTime = time.Hour
			if customize != nil {
				customize(opts)
			}
			client, err := NewSshUdpClient(opts)
			require.NoError(t, err)
			t.Cleanup(func() { _ = client.Close() })
			require.Equal(t, 1, relay.count())
			fn(t, client, relay)
		})
	}
}

func ageClient(client *SshUdpClient) {
	client.activeChecker.lastAliveTime.Store(time.Now().Add(-time.Minute).UnixMilli())
}

func requireAlive(t *testing.T, client *SshUdpClient, since time.Time) {
	t.Helper()
	require.Eventually(t, func() bool {
		return !client.activeChecker.isTimeout() && client.activeChecker.getAliveTime() >= since.UnixMilli()
	}, 2*time.Second, 5*time.Millisecond)
}

func TestTimeoutChecker_Expire(t *testing.T) {
	checker := newTimeoutChecker(time.Hour)
	defer checker.Close()
	timeouts := make(chan struct{}, 2)
	checker.onTimeout(func() { timeouts <- struct{}{} })

	checker.expire()
	require.True(t, checker.isTimeout())
	checker.expire()
	<-timeouts

	checker.updateNow()
	require.NoError(t, checker.waitUntilReconnected())
	require.Empty(t, timeouts, "expiring twice is one timeout")

	checker.Close()
	checker.expire() // must not block
}

func TestTimeoutChecker_ExpireRejectsOldAnswers(t *testing.T) {
	checker := newTimeoutChecker(time.Hour)
	defer checker.Close()
	now := time.Now().UnixMilli()
	checker.lastAliveTime.Store(now - 1000)
	checker.expire()

	checker.updateTime(now - 500) // was on its way when the path was given up
	require.Never(t, func() bool { return !checker.isTimeout() }, 50*time.Millisecond, time.Millisecond)
	checker.updateTime(time.Now().UnixMilli())
	require.NoError(t, checker.waitUntilReconnected())

	// With the clock set back after the expiry, answers still count.
	checker.expire()
	checker.expiredAt = time.Now().Add(time.Hour).UnixMilli()
	checker.updateTime(checker.getAliveTime() + 1)
	require.NoError(t, checker.waitUntilReconnected())
}

func TestWake_StalePath(t *testing.T) {
	forEachWakeMode(t, nil, func(t *testing.T, client *SshUdpClient, relay *roamingRelay) {
		relay.killFlows()
		ageClient(client)

		// Packets that were left in the socket make the old path look alive.
		done := make(chan struct{})
		defer close(done)
		go func() {
			for {
				select {
				case <-done:
					return
				case <-time.After(time.Millisecond):
					client.clientProxy.serverChecker.updateNow()
				}
			}
		}()

		begin := time.Now()
		client.Wake(false)
		requireAlive(t, client, begin)
		require.Equal(t, 2, relay.count())
	})
}

func TestWake_LostSocket(t *testing.T) {
	forEachWakeMode(t, nil, func(t *testing.T, client *SshUdpClient, relay *roamingRelay) {
		client.clientProxy.clearBackendConn(nil)
		begin := time.Now()
		client.Wake(false)
		requireAlive(t, client, begin)
		require.Equal(t, 2, relay.count())
	})
}

func TestWake_KeepsWorkingPath(t *testing.T) {
	forEachWakeMode(t, nil, func(t *testing.T, client *SshUdpClient, relay *roamingRelay) {
		client.Wake(false)
		begin := time.Now()
		client.Wake(true)
		requireAlive(t, client, begin)
		time.Sleep(client.pathCheckTime() + 200*time.Millisecond)
		require.Equal(t, 1, relay.count())
	})
}

func TestWake_OverdueHeartbeat(t *testing.T) {
	forEachWakeMode(t, nil, func(t *testing.T, client *SshUdpClient, relay *roamingRelay) {
		ageClient(client) // but the server was heard a moment ago
		begin := time.Now()
		client.Wake(true)
		requireAlive(t, client, begin)
		time.Sleep(client.pathCheckTime() + 200*time.Millisecond)
		require.Equal(t, 1, relay.count())
	})
}

func TestWake_PathChanged(t *testing.T) {
	forEachWakeMode(t, nil, func(t *testing.T, client *SshUdpClient, relay *roamingRelay) {
		relay.killFlows()
		begin := time.Now()
		for range 10 {
			client.Wake(true)
		}
		requireAlive(t, client, begin)
		require.Equal(t, 2, relay.count())
	})
}

// startMutedAttempt leaves the client in a reconnect that gets no answer.
func startMutedAttempt(t *testing.T, client *SshUdpClient, relay *roamingRelay) {
	t.Helper()
	relay.muted.Store(true)
	ageClient(client)
	client.Wake(false)
	require.Eventually(t, func() bool { return relay.count() == 2 }, time.Second, 5*time.Millisecond)
}

func TestWake_OldAttempt(t *testing.T) {
	forEachWakeMode(t, nil, func(t *testing.T, client *SshUdpClient, relay *roamingRelay) {
		startMutedAttempt(t, client, relay)
		time.Sleep(1100 * time.Millisecond)

		// Its interface is gone, but the next one works.
		relay.killFlows()
		relay.muted.Store(false)
		begin := time.Now()
		client.Wake(true)
		requireAlive(t, client, begin)
		require.Less(t, time.Since(begin), 400*time.Millisecond, "an old attempt is not waited for")
		require.Equal(t, 3, relay.count())
	})
}

func TestWake_LastWakeDuringYoungAttempt(t *testing.T) {
	forEachWakeMode(t, nil, func(t *testing.T, client *SshUdpClient, relay *roamingRelay) {
		startMutedAttempt(t, client, relay)
		relay.killFlows()
		relay.muted.Store(false)
		begin := time.Now()
		client.Wake(true) // and none after it
		requireAlive(t, client, begin)
		require.Equal(t, 3, relay.count())
	})
}

func TestWake_BurstDuringAttempt(t *testing.T) {
	forEachWakeMode(t, nil, func(t *testing.T, client *SshUdpClient, relay *roamingRelay) {
		startMutedAttempt(t, client, relay)
		for range 20 {
			client.Wake(true)
		}
		time.Sleep(300 * time.Millisecond)
		require.Equal(t, 2, relay.count(), "a young attempt gets its chance")
		time.Sleep(time.Second)
		require.Equal(t, 3, relay.count(), "a burst is one change")
	})
}

func TestWake_ChangeDuringCheck(t *testing.T) {
	forEachWakeMode(t, nil, func(t *testing.T, client *SshUdpClient, relay *roamingRelay) {
		begin := time.Now()
		client.Wake(true)
		requireAlive(t, client, begin) // the first change left the path working

		relay.killFlows()
		begin = time.Now()
		client.Wake(true)
		requireAlive(t, client, begin)
		require.Equal(t, 2, relay.count())
	})
}

func TestWake_SuccessiveHandoffs(t *testing.T) {
	forEachWakeMode(t, nil, func(t *testing.T, client *SshUdpClient, relay *roamingRelay) {
		for i := range 4 {
			// Times are in milliseconds, and an answer takes less here.
			time.Sleep(2 * time.Millisecond)
			relay.killFlows()
			time.Sleep(2 * time.Millisecond)
			begin := time.Now()
			client.Wake(true)
			requireAlive(t, client, begin) // the next change follows at once
			require.Equal(t, i+2, relay.count())
		}
	})
}

func TestWake_IgnoresOldAnswers(t *testing.T) {
	forEachWakeMode(t, nil, func(t *testing.T, client *SshUdpClient, relay *roamingRelay) {
		begin := time.Now()
		sent := begin.Add(-time.Second).UnixMilli()
		client.activeChecker.lastAliveTime.Store(sent)
		client.clientProxy.clearBackendConn(nil)
		client.Wake(false)
		for i := range int64(20) {
			client.activeChecker.updateTime(sent + i + 1)
		}
		requireAlive(t, client, begin)
		require.Equal(t, 2, relay.count())
	})
}

func TestNewStream_Canceled(t *testing.T) {
	forEachWakeMode(t, nil, func(t *testing.T, client *SshUdpClient, relay *roamingRelay) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		time.AfterFunc(100*time.Millisecond, cancel)
		begin := time.Now()
		_, err := client.newStream(ctx, "dial-udp", nil) // the test server never answers it
		require.Error(t, err)
		require.Less(t, time.Since(begin), time.Second)
	})
}

// stalledRelay accepts streams and never answers on them.
type stalledRelay struct {
	startupProtocol
	streams atomic.Int32
	release chan struct{}
}

func (r *stalledRelay) newStream(context.Context) (Stream, error) {
	r.streams.Add(1)
	conn, peer := net.Pipe()
	go func() { _, _ = io.Copy(io.Discard, peer); _ = peer.Close() }()
	return stuckCloseStream{startupPipeStream{conn}, r.release}, nil
}

// stuckCloseStream closes like an smux stream whose last frame does not get out.
type stuckCloseStream struct {
	startupPipeStream
	release chan struct{}
}

func (s stuckCloseStream) Close() error {
	_ = s.startupPipeStream.Close()
	<-s.release
	return nil
}

type stuckCloseConn struct {
	PacketConn
	release chan struct{}
}

func (c *stuckCloseConn) Close() error {
	_ = c.PacketConn.Close()
	<-c.release
	return nil
}

// gatedConn completes a read with whatever the test sends, even after Close.
type gatedConn struct {
	PacketConn
	reading chan struct{} // a read has begun
	packets chan string
}

func (c *gatedConn) Close() error { return nil }

func (c *gatedConn) Read(buf []byte) (int, error) {
	poke(c.reading)
	return copy(buf, <-c.packets), nil
}

func TestClientProxy_RetiredConn(t *testing.T) {
	proxy := &clientProxy{client: &SshUdpClient{}, serverChecker: newTimeoutChecker(time.Hour)}
	defer proxy.serverChecker.Close()
	proxy.backendCond = sync.NewCond(&proxy.backendMutex)
	use := func() *gatedConn {
		conn := &gatedConn{reading: make(chan struct{}, 1), packets: make(chan string)}
		proxy.backendMutex.Lock()
		proxy.backendConn.Store(&serverConnHolder{conn})
		proxy.backendCond.Broadcast()
		proxy.backendMutex.Unlock()
		return conn
	}
	retire := func() {
		proxy.clearBackendConn(nil)
		proxy.serverChecker.expire()
	}
	requireStillLost := func() {
		t.Helper()
		require.Never(t, func() bool { return !proxy.serverChecker.isTimeout() }, 50*time.Millisecond, time.Millisecond)
	}
	received := make(chan string)
	read := func() {
		buf := make([]byte, 64)
		n, _, _ := proxy.ReadFrom(buf)
		received <- string(buf[:n])
	}

	old := use()
	go read()
	<-old.reading
	old.packets <- "first"
	require.Equal(t, "first", <-received)

	// The read is under way when the connection is replaced.
	go read()
	<-old.reading
	retire()
	current := use()
	old.packets <- "late"
	requireStillLost()
	current.packets <- "new"
	require.Equal(t, "new", <-received)
	require.NoError(t, proxy.serverChecker.waitUntilReconnected())

	// KCP counts a packet once it is decrypted, which can be after that.
	retire()
	proxy.serverHeard()
	requireStillLost()
	use()
	proxy.serverHeard()
	requireStillLost()
}

func TestWake_StuckClose(t *testing.T) {
	forEachWakeMode(t, nil, func(t *testing.T, client *SshUdpClient, relay *roamingRelay) {
		release := make(chan struct{})
		defer close(release)
		old := client.clientProxy.backendConn.Load()
		client.clientProxy.backendConn.Store(&serverConnHolder{&stuckCloseConn{old.PacketConn, release}})
		ageClient(client)
		begin := time.Now()
		client.Wake(false)
		requireAlive(t, client, begin)
		require.Equal(t, 2, relay.count())
	})
}

// A canceled attempt leaves its reader behind for a moment. Run with -race.
func TestRenew_CanceledWhileAuthenticating(t *testing.T) {
	forEachWakeMode(t, nil, func(t *testing.T, client *SshUdpClient, relay *roamingRelay) {
		for i := range 200 {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			time.AfterFunc(time.Duration(i%40)*10*time.Microsecond, cancel)
			_ = client.clientProxy.renewTransportPath(ctx, nil)
			cancel()
		}
	})
}

func TestWake_StalledRelay(t *testing.T) {
	forEachWakeMode(t, nil, func(t *testing.T, client *SshUdpClient, relay *roamingRelay) {
		begin := time.Now()
		client.Wake(true)
		requireAlive(t, client, begin)

		jump := &stalledRelay{release: make(chan struct{})}
		defer close(jump.release)
		jumpChecker := newTimeoutChecker(0)
		t.Cleanup(jumpChecker.Close)
		client.proxyClient = &SshUdpClient{protoClient: jump, activeChecker: jumpChecker}
		ageClient(client)
		client.Wake(false)
		require.Eventually(t, func() bool { return jump.streams.Load() == 1 }, time.Second, 5*time.Millisecond)

		time.Sleep(1100 * time.Millisecond)
		client.Wake(true)
		require.Eventually(t, func() bool { return jump.streams.Load() == 2 }, 400*time.Millisecond, 5*time.Millisecond)
	})
}

func TestWake_HonorsPause(t *testing.T) {
	forEachWakeMode(t, func(opts *UdpClientOptions) {
		opts.ShouldPauseReconnect = func() (bool, string) { return true, "test" }
	}, func(t *testing.T, client *SshUdpClient, relay *roamingRelay) {
		ageClient(client)
		client.Wake(false)
		client.Wake(true)
		time.Sleep(300 * time.Millisecond)
		require.Equal(t, 1, relay.count())
	})
}

func TestWake_EndsPause(t *testing.T) {
	forEachWakeMode(t, func(opts *UdpClientOptions) {
		var calls atomic.Int32
		opts.ShouldPauseReconnect = func() (bool, string) { return calls.Add(1) == 1, "test" }
	}, func(t *testing.T, client *SshUdpClient, relay *roamingRelay) {
		ageClient(client)
		client.Wake(false)
		time.Sleep(200 * time.Millisecond)
		require.Equal(t, 1, relay.count())
		begin := time.Now()
		client.Wake(false)
		requireAlive(t, client, begin)
		require.Equal(t, 2, relay.count())
	})
}

func TestWake_Closed(t *testing.T) {
	forEachWakeMode(t, nil, func(t *testing.T, client *SshUdpClient, relay *roamingRelay) {
		require.NoError(t, client.Close())
		client.Wake(false)
		client.Wake(true)
		time.Sleep(100 * time.Millisecond)
		require.Equal(t, 1, relay.count())
	})
}
