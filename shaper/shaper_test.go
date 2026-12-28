package shaper

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	easycrypto "github.com/nange/easyss/v3/crypto"
	"github.com/nange/easyss/v3/protocol"
	"github.com/nange/easyss/v3/util/bytespool"
	"github.com/nange/easyss/v3/util/netbuf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// 防回归：整形器的默认值与边界只由 Config.Normalize 一处给出。
func TestConfigNormalize(t *testing.T) {
	got := Config{}.Normalize()
	assert.Equal(t, config.DefaultBatchWindowMS, got.BatchWindowMS, "BatchWindowMS = %d, want %d", got.BatchWindowMS, config.DefaultBatchWindowMS)
	assert.InDelta(t, config.DefaultCoverBudgetRatio, got.BudgetRatio, 0, "BudgetRatio = %v, want %v", got.BudgetRatio, config.DefaultCoverBudgetRatio)
	assert.Equal(t, config.DefaultCoverBudgetCap, got.BudgetCap, "BudgetCap = %d, want %d", got.BudgetCap, config.DefaultCoverBudgetCap)
	assert.Equal(t, defaultCoverIdleTimeoutMS, got.IdleTimeout, "IdleTimeout = %d, want %d", got.IdleTimeout, defaultCoverIdleTimeoutMS)
	assert.Equal(t, defaultCoverMinSize, got.MinSize, "size range = [%d,%d], want [%d,%d]", got.MinSize, got.MaxSize, defaultCoverMinSize, defaultCoverMaxSize)
	assert.Equal(t, defaultCoverMaxSize, got.MaxSize, "size range = [%d,%d], want [%d,%d]", got.MinSize, got.MaxSize, defaultCoverMinSize, defaultCoverMaxSize)

	capped := Config{
		BatchWindowMS: 100,
		BudgetRatio:   2,
		BudgetCap:     -1,
		IdleTimeout:   -5,
	}.Normalize()
	assert.Equal(t, maxBatchWindowMS, capped.BatchWindowMS, "BatchWindowMS = %d, want %d", capped.BatchWindowMS, maxBatchWindowMS)
	assert.InDelta(t, config.DefaultCoverBudgetRatio, capped.BudgetRatio, 0, "BudgetRatio = %v, want the default", capped.BudgetRatio)
	assert.Equal(t, config.DefaultCoverBudgetCap, capped.BudgetCap, "BudgetCap = %d, want the default", capped.BudgetCap)
	assert.Equal(t, defaultCoverIdleTimeoutMS, capped.IdleTimeout, "IdleTimeout = %d, want the default", capped.IdleTimeout)

	kept := Config{BatchWindowMS: 7, BudgetRatio: 0.5, BudgetCap: 4096}.Normalize()
	assert.Equal(t, 7, kept.BatchWindowMS, "in-range values changed: %+v", kept)
	assert.InDelta(t, 0.5, kept.BudgetRatio, 0, "in-range values changed: %+v", kept)
	assert.Equal(t, 4096, kept.BudgetCap, "in-range values changed: %+v", kept)
}

// 服务端下行有独立的批量窗口默认值：归一化仍只有一处实现，两端只是默认值不同。
func TestConfigNormalizeServer(t *testing.T) {
	got := Config{}.NormalizeServer()
	assert.Equal(t, config.DefaultServerBatchWindowMS, got.BatchWindowMS, "BatchWindowMS = %d, want %d", got.BatchWindowMS, config.DefaultServerBatchWindowMS)
	assert.Less(t, config.DefaultServerBatchWindowMS, config.DefaultBatchWindowMS, "server batch window %d must be shorter than the client default %d", config.DefaultServerBatchWindowMS, config.DefaultBatchWindowMS)
	{
		kept := (Config{BatchWindowMS: 4}).NormalizeServer()
		assert.Equal(t, 4, kept.BatchWindowMS, "explicit BatchWindowMS = %d, want 4 (untouched)", kept.BatchWindowMS)
	}
	{
		capped := (Config{BatchWindowMS: 100}).NormalizeServer()
		assert.Equal(t, maxBatchWindowMS, capped.BatchWindowMS, "BatchWindowMS = %d, want %d (capped)", capped.BatchWindowMS, maxBatchWindowMS)
	}
}

func TestBuildPaddingFrame(t *testing.T) {
	tests := []struct {
		name      string
		totalSize int
	}{
		{"tiny", 32},
		{"small", 256},
		{"medium", 700},
		{"large", 1600},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			frame, ok := BuildPaddingFrame(tt.totalSize, 0)
			require.True(t, ok, "expected padding frame to be produced")
			require.Equal(t, protocol.FramePADDING, frame.Type, "expected PADDING frame, got %d", frame.Type)
			require.NotZero(t, frame.Length, "padding frame length is 0")
		})
	}
}

// budget 是这条记录可用的总空间，放不下时返回 false；用当前容量做预算，
// 避免为了填充把缓冲区从 4KB 撑到 64KB。
func TestBuildPaddingFrameBudget(t *testing.T) {
	// 700 字节的记录会被填充到 1500~2000 区间（见 computePadPayloadSize），800 放不下、4096 放得下。
	{
		_, ok := BuildPaddingFrame(700, 800)
		require.False(t, ok, "budget 不足时不应产生填充")
	}
	{
		_, ok := BuildPaddingFrame(700, 4096)
		require.True(t, ok, "budget 充足时应产生填充")
	}
	{
		_, ok := BuildPaddingFrame(700, 1<<20)
		require.True(t, ok, "budget 超限时应退化为按线上上限判断")
	}
}

func TestBatchShaperFlushesBeforePlainRecordLimit(t *testing.T) {
	masterKey, err := easycrypto.DeriveMasterKey("batch-limit-test-key")
	require.NoError(t, err)
	salt := []byte("1234567890123456")
	endpoint := "/v3/tcp"
	sk, err := easycrypto.NewStreamKeys(masterKey, salt, endpoint)
	require.NoError(t, err)

	var out bytes.Buffer
	bs := New(newTestWriter(t, sk, &out), Config{BatchWindowMS: 1000})
	// 提前登记补偿关闭：PushData/Flush 中途失败时也不能把注入器与定时器留给后面的测试。
	t.Cleanup(func() { _ = bs.Close() })
	// 载荷取记录上限的一半：两帧加上帧头就触发预冲刷，边界正好压在"两帧之和"上。
	const pushes = 4
	payload := make([]byte, protocol.MaxWriteRecordPlaintext/2)
	for range pushes {
		{
			err := bs.PushData(payload)
			require.NoError(t, err)
		}
	}
	{
		err := bs.Flush()
		require.NoError(t, err)
	}
	// 读取 out 之前必须先 Close 冻结写入端：否则 cover 注入器会把新记录写回同一个无锁 buffer，
	// 与读取端之间没有 happens-before，-race 会报 DATA RACE。
	{
		err := bs.Close()
		require.NoError(t, err)
	}

	rr := newTestReader(t, sk, &out)
	records := 0
	dataBytes := 0
	for {
		plaintext, err := rr.ReadRecord()
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err)
		// 断言的是写入侧上限：protocol.MaxReadRecordPlaintext 只是解码侧的天花板，用它断言等于没断言。
		require.LessOrEqual(t, len(plaintext), protocol.MaxWriteRecordPlaintext, "record plaintext size %d exceeds max %d", len(plaintext), protocol.MaxWriteRecordPlaintext)
		// 只统计 DATA 载荷：PADDING/COVER 会混进记录明文，按总长度比较会掩盖丢帧。
		for len(plaintext) > 0 {
			f, n, err := protocol.DecodeFrame(plaintext)
			require.NoError(t, err, "DecodeFrame")
			if f.Type == protocol.FrameDATA {
				dataBytes += len(f.Payload)
			}
			plaintext = plaintext[n:]
		}
		records++
	}
	{
		want := pushes * len(payload)
		require.Equal(t, want, dataBytes, "记录里的 DATA 字节 = %d，want %d（预冲刷丢帧了）", dataBytes, want)
	}
	require.Positive(t, records, "没有写出任何记录")
}

// 增长不得静默跳过：跳过会让 AppendFrame 自行 realloc 而绕过池。
func TestBatchShaperGrowFromNilBuffer(t *testing.T) {
	masterKey, err := easycrypto.DeriveMasterKey("batch-grow-nil")
	require.NoError(t, err)
	sk, err := easycrypto.NewStreamKeys(masterKey, []byte("1234567890123456"), "/v3/tcp")
	require.NoError(t, err)

	var out bytes.Buffer
	bs := New(newTestWriter(t, sk, &out), Config{BatchWindowMS: 1000})
	t.Cleanup(func() { _ = bs.Close() })
	impl := bs.(*batchShaper)

	impl.mu.Lock()
	impl.plaintext = nil
	impl.mu.Unlock()

	// 上界取写入上限 protocol.MaxWriteRecordPlaintext，解码侧上限与写入侧的增长边界无关。
	{
		err := bs.PushData(make([]byte, 1024))
		require.NoError(t, err, "PushData 在 nil 缓冲区上失败")
	}
	impl.mu.Lock()
	got := cap(impl.plaintext)
	impl.mu.Unlock()
	require.GreaterOrEqual(t, got, 1024+protocol.FrameHeaderSize, "nil 缓冲区增长后 cap = %d，超出预期区间 [%d, %d]", got, 1024+protocol.FrameHeaderSize, protocol.MaxWriteRecordPlaintext)
	require.LessOrEqual(t, got, protocol.MaxWriteRecordPlaintext, "nil 缓冲区增长后 cap = %d，超出预期区间 [%d, %d]", got, 1024+protocol.FrameHeaderSize, protocol.MaxWriteRecordPlaintext)
}

func TestBatchShaperStartsWithMinimalBuffer(t *testing.T) {
	masterKey, err := easycrypto.DeriveMasterKey("batch-min-buffer")
	require.NoError(t, err)
	sk, err := easycrypto.NewStreamKeys(masterKey, []byte("1234567890123456"), "/v3/tcp")
	require.NoError(t, err)

	var out bytes.Buffer
	bs := New(newTestWriter(t, sk, &out), Config{BatchWindowMS: 1000})
	t.Cleanup(func() { _ = bs.Close() })

	impl := bs.(*batchShaper)
	impl.mu.Lock()
	got := cap(impl.plaintext)
	impl.mu.Unlock()
	require.Equal(t, protocol.MinRecordBufferSize, got, "新流的明文缓冲区 cap = %d, want %d", got, protocol.MinRecordBufferSize)

	impl.mu.Lock()
	err = impl.appendFrameLocked(protocol.FrameDATA, make([]byte, 512), false)
	grown := cap(impl.plaintext)
	impl.mu.Unlock()
	require.NoError(t, err, "appendFrameLocked")
	require.Equal(t, protocol.MinRecordBufferSize, grown, "推入 512B 后 cap = %d, want %d（不应增长）", grown, protocol.MinRecordBufferSize)
}

// 断言的是 protocol.MaxReadRecordPlaintext（65,536）而不是更小的 MaxWriteRecordPlaintext：
// 明文缓冲的请求量是"帧 + 帧头"，记录上限取整后正好落到 64KB 档位。
// 观察点必须落在没有触发冲刷的帧上：冲刷会把缓冲区换出并归还池，测到的是最小缓冲。
func TestBatchShaperBufferGrowsOnDemand(t *testing.T) {
	masterKey, err := easycrypto.DeriveMasterKey("batch-grow")
	require.NoError(t, err)
	sk, err := easycrypto.NewStreamKeys(masterKey, []byte("1234567890123456"), "/v3/tcp")
	require.NoError(t, err)

	var out bytes.Buffer
	bs := New(newTestWriter(t, sk, &out), Config{BatchWindowMS: 1000})
	t.Cleanup(func() { _ = bs.Close() })
	impl := bs.(*batchShaper)

	// 单帧 8KB 超过初始 4KB，但不到冲刷阈值，增长后的缓冲区会留在流里。
	const frame = 8 * 1024
	require.Less(t, frame+protocol.FrameHeaderSize, impl.flushThreshold, "测试自身选错了载荷：%d 字节的帧会直接触发冲刷", frame)
	{
		err := bs.PushData(make([]byte, frame))
		require.NoError(t, err, "PushData")
	}
	impl.mu.Lock()
	grown := cap(impl.plaintext)
	impl.mu.Unlock()
	require.GreaterOrEqual(t, grown, frame+protocol.FrameHeaderSize, "推入 %d 字节后 cap = %d，不足以容纳该帧", frame, grown)
	require.LessOrEqual(t, grown, protocol.MaxReadRecordPlaintext, "cap = %d 超过 64KB 档位 %d", grown, protocol.MaxReadRecordPlaintext)

	// 推到尺寸边界：无论走预冲刷还是阈值冲刷，缓冲区都不得越过 64KB 档位。
	for range 16 {
		{
			err := bs.PushData(make([]byte, 8*1024))
			require.NoError(t, err, "PushData")
		}
		impl.mu.Lock()
		cur := cap(impl.plaintext)
		impl.mu.Unlock()
		require.LessOrEqual(t, cur, protocol.MaxReadRecordPlaintext, "冲刷后 cap = %d 超过 64KB 档位 %d", cur, protocol.MaxReadRecordPlaintext)
	}
	{
		err := bs.Flush()
		require.NoError(t, err, "Flush")
	}
	impl.mu.Lock()
	afterFlush := cap(impl.plaintext)
	impl.mu.Unlock()
	require.Equal(t, protocol.MinRecordBufferSize, afterFlush, "冲刷后 cap = %d, want %d（大缓冲区应换回初始大小）", afterFlush, protocol.MinRecordBufferSize)
}

// 单帧上限是记录上限而不是冲刷阈值：用阈值做尺寸校验会把最大 UDP 数据报判成错误。
func TestBatchShaperAcceptsLargeDatagramFrame(t *testing.T) {
	masterKey, err := easycrypto.DeriveMasterKey("batch-large-datagram")
	require.NoError(t, err)
	sk, err := easycrypto.NewStreamKeys(masterKey, []byte("1234567890123456"), "/v3/tcp")
	require.NoError(t, err)

	var out bytes.Buffer
	bs := New(newTestWriter(t, sk, &out), Config{BatchWindowMS: 1000})
	t.Cleanup(func() { _ = bs.Close() })

	payload := make([]byte, protocol.MaxUDPDataSize)
	{
		err := bs.PushData(payload)
		require.NoError(t, err, "PushData(MaxUDPDataSize)")
	}

	{
		err := bs.PushData(make([]byte, protocol.MaxWriteRecordPlaintext+1))
		require.Error(t, err, "超过 MaxWriteRecordPlaintext 的帧应被拒绝")
	}
}

// netbuf 把 TCPStreamBufferSize(15,360) 与 ServerTCPStreamBufferSize(31,744) 向上取到 2 的幂，
// copyLocalToRemote 与 copyFromTarget 会原样 PushData 这个长度。
// 记录上限一旦小于它们（例如跟着 UDP 一起缩到 16,365），第一次读满就会被单帧校验打断。
func TestBatchShaperAcceptsNetbufReadFrames(t *testing.T) {
	masterKey, err := easycrypto.DeriveMasterKey("batch-netbuf-frames")
	require.NoError(t, err)
	sk, err := easycrypto.NewStreamKeys(masterKey, []byte("1234567890123456"), "/v3/tcp")
	require.NoError(t, err)

	var out bytes.Buffer
	bs := New(newTestWriter(t, sk, &out), Config{BatchWindowMS: 1000})
	t.Cleanup(func() { _ = bs.Close() })

	pushed := 0
	for _, max := range []int{config.TCPStreamBufferSize, config.ServerTCPStreamBufferSize} {
		r := netbuf.NewReader(protocol.MinRecordBufferSize, max)
		for range 4 {
			r.Grow()
		}
		buf := r.Buf()
		{
			err := bs.PushData(buf)
			require.NoError(t, err, "PushData(%d)（netbuf max=%d）", len(buf), max)
		}
		pushed += len(buf)
		r.Release()
	}
	// 先冻结写入端再读，理由见 TestBatchShaperFlushesBeforePlainRecordLimit。
	{
		err := bs.Close()
		require.NoError(t, err)
	}

	rr := newTestReader(t, sk, &out)
	dataBytes := 0
	for {
		record, err := rr.ReadRecord()
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err)
		for len(record) > 0 {
			f, n, err := protocol.DecodeFrame(record)
			require.NoError(t, err, "DecodeFrame")
			if f.Type == protocol.FrameDATA {
				dataBytes += len(f.Payload)
			}
			record = record[n:]
		}
	}
	require.Equal(t, pushed, dataBytes, "解出的 DATA 字节 = %d，推入 %d（读缓冲满档的帧丢了数据）", dataBytes, pushed)
}

// 三条都要成立：最大数据报帧放得进一条记录；它的满记录正好落在 16KB 档位内；
// recordCeiling 与加密侧写入上限同值，否则整形器能攒出 WriteRecord 拒绝的明文，打断正常的流。
func TestBatchShaperMaxDatagramStaysInPoolClass(t *testing.T) {
	masterKey, err := easycrypto.DeriveMasterKey("batch-ceiling-test-key")
	require.NoError(t, err)
	sk, err := easycrypto.NewStreamKeys(masterKey, []byte("1234567890123456"), "/v3/udp")
	require.NoError(t, err)

	var out bytes.Buffer
	bs := New(newTestWriter(t, sk, &out), Config{BatchWindowMS: 1000})
	t.Cleanup(func() { _ = bs.Close() })
	impl := bs.(*batchShaper)

	{
		maxFrame := protocol.MaxUDPDataSize + protocol.FrameHeaderSize
		require.LessOrEqual(t, maxFrame, impl.recordCeiling, "最大单帧 %d 超过记录上限 %d，会被误判为超限", maxFrame, impl.recordCeiling)
	}
	{
		got := protocol.MaxUDPDataSize + protocol.FrameHeaderSize + protocol.MaxCipherLenSize + protocol.MaxTagOverhead
		require.Equal(t, protocol.UDPPoolClassSize, got, "最大数据报的满记录线上长度 %d，不等于 16KB 档位 %d", got, protocol.UDPPoolClassSize)
	}
	require.Equal(t, protocol.MaxWriteRecordPlaintext, impl.recordCeiling, "记录上限 %d 与加密侧的写入上限 %d 不一致", impl.recordCeiling, protocol.MaxWriteRecordPlaintext)

	{
		err := bs.PushData(make([]byte, protocol.MaxUDPDataSize))
		require.NoError(t, err, "PushData(MaxUDPDataSize)")
	}
	// 先冻结写入端再读，理由见 TestBatchShaperFlushesBeforePlainRecordLimit。
	{
		err := bs.Close()
		require.NoError(t, err)
	}

	rr := newTestReader(t, sk, &out)
	for {
		plaintext, err := rr.ReadRecord()
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err)
		require.LessOrEqual(t, len(plaintext), impl.recordCeiling, "记录明文 %d 超过上限 %d（整块记录会落到 128KB 档）", len(plaintext), impl.recordCeiling)
	}
}

// 一条记录是一笔写入（长度前缀与密文共用同一块池缓冲），lens[i] 就是第 i 条记录的线上长度。
type recordProbe struct {
	bytes.Buffer
	lens []int
	caps []int
}

func (p *recordProbe) Write(b []byte) (int, error) {
	p.lens = append(p.lens, len(b))
	p.caps = append(p.caps, cap(b))
	return p.Buffer.Write(b)
}

// 单帧校验管不到多帧累积，唯一守住记录明文上限的是 appendFrameLocked 的预冲刷边界。
// 每轮刻意推两帧、长度之和落在记录上限与线上格式上限之间，覆盖多种切分方式。
func TestBatchShaperRecordStaysUnderCeilingOnAccumulation(t *testing.T) {
	masterKey, err := easycrypto.DeriveMasterKey("batch-accumulation-key")
	require.NoError(t, err)
	sk, err := easycrypto.NewStreamKeys(masterKey, []byte("1234567890123456"), "/v3/tcp")
	require.NoError(t, err)

	probe := &recordProbe{}
	bs := New(newTestWriter(t, sk, probe), Config{BatchWindowMS: 10000})
	t.Cleanup(func() { _ = bs.Close() })
	impl := bs.(*batchShaper)

	// 两帧载荷之和加帧头必须落在 (recordCeiling, MaxReadRecordPlaintext] 这条 19 字节宽的窄缝里。
	limitSum := protocol.MaxReadRecordPlaintext - 2*protocol.FrameHeaderSize

	pushed := 0
	pairs := 0
	for _, first := range []int{16, 100, 4096, 8192, 16384, 32768} {
		second := limitSum - first
		if second < 0 || second > protocol.MaxWriteRecordPlaintext-protocol.FrameHeaderSize {
			continue
		}
		sum := first + second + 2*protocol.FrameHeaderSize
		if sum <= impl.recordCeiling || sum > protocol.MaxReadRecordPlaintext {
			continue
		}
		for _, size := range []int{first, second} {
			{
				err := bs.PushData(make([]byte, size))
				require.NoError(t, err, "PushData(%d)", size)
			}
			pushed += size
		}
		pairs++
		{
			err := bs.Flush()
			require.NoError(t, err)
		}
	}
	require.Positive(t, pairs, "没有任何一对帧落在测试窗口内，用例退化为空转")
	// 先冻结写入端再读，理由见 TestBatchShaperFlushesBeforePlainRecordLimit。
	{
		err := bs.Close()
		require.NoError(t, err)
	}

	require.NotEmpty(t, probe.lens, "没有任何记录写出")
	for i, l := range probe.lens {
		plaintext := l - protocol.MaxCipherLenSize - protocol.MaxTagOverhead
		require.LessOrEqual(t, plaintext, impl.recordCeiling, "第 %d 条记录明文 %d 超过上限 %d（整块记录会向上跳档）", i, plaintext, impl.recordCeiling)
		require.LessOrEqual(t, probe.caps[i], protocol.MaxReadRecordPlaintext, "第 %d 条记录引用 cap = %d 的池缓冲，超过 64KB 档位 %d", i, probe.caps[i], protocol.MaxReadRecordPlaintext)
	}

	// 预冲刷只切记录边界：DATA 载荷之和必须等于推入总量（填充帧不属于 DATA）。
	rr := newTestReader(t, sk, &probe.Buffer)
	dataBytes := 0
	for {
		record, err := rr.ReadRecord()
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err)
		for len(record) > 0 {
			frame, n, err := protocol.DecodeFrame(record)
			require.NoError(t, err, "解码记录内的帧")
			if frame.Type == protocol.FrameDATA {
				dataBytes += len(frame.Payload)
			}
			record = record[n:]
		}
	}
	require.Equal(t, pushed, dataBytes, "解出的 DATA 字节 = %d，推入 %d（预冲刷丢了数据）", dataBytes, pushed)
}

// cover 尺寸必须钳到线缆格式上限，否则会写出截断的 uint16 长度，或让 bytespool.Get 返回 nil。
func TestCoverNormalizeClampsFrameSize(t *testing.T) {
	cfg := Config{
		BudgetRatio: 0.10,
		MinSize:     200_000, // > 65535 且 > bytespool 上限
		MaxSize:     1_000_000,
		BudgetCap:   2_000_000,
	}.Normalize()

	maxFramePayload := protocol.MaxWriteRecordPlaintext - protocol.FrameHeaderSize
	require.LessOrEqual(t, cfg.MinSize, maxFramePayload, "cover size range not clamped: min=%d max=%d", cfg.MinSize, cfg.MaxSize)
	require.LessOrEqual(t, cfg.MaxSize, maxFramePayload, "cover size range not clamped: min=%d max=%d", cfg.MinSize, cfg.MaxSize)
	require.GreaterOrEqual(t, cfg.MaxSize, cfg.MinSize, "MaxSize %d < MinSize %d after clamping", cfg.MaxSize, cfg.MinSize)

	ci := newCoverInjector(cfg.Cover, func(protocol.Frame) error { return nil }, func() bool { return false })
	require.NotNil(t, ci, "expected non-nil coverInjector")
	defer ci.stop()

	minSize, maxSize := ci.coverFrameSizeRange()
	require.LessOrEqual(t, minSize, maxFramePayload, "cover size range not clamped: min=%d max=%d", minSize, maxSize)
	require.LessOrEqual(t, maxSize, maxFramePayload, "cover size range not clamped: min=%d max=%d", minSize, maxSize)
}

func TestCoverInjectorSkipsDuringActiveStreaming(t *testing.T) {
	var injected []protocol.Frame
	var mu sync.Mutex
	closed := atomic.Bool{}

	// IdleTimeout 取足够大，使活跃期（约 100ms）即使遇到 CI 调度停顿也不会被误判为空闲：
	// 活跃期持续 addBudget 模拟在线流量，必须按真实时间跨过多个定时器周期才能验证空闲判定。
	const idleTimeoutMS = 400
	ci := newCoverInjector(Cover{
		BudgetRatio: 0.10,
		IdleTimeout: idleTimeoutMS,
		MinSize:     64,
		MaxSize:     512,
		BudgetCap:   64 * 1024,
	}, func(f protocol.Frame) error {
		mu.Lock()
		injected = append(injected, f)
		mu.Unlock()
		return nil
	}, func() bool { return closed.Load() })
	require.NotNil(t, ci, "expected non-nil coverInjector")
	defer ci.stop()

	activeUntil := time.Now().Add(time.Duration(idleTimeoutMS) * time.Millisecond / 4)
	for time.Now().Before(activeUntil) {
		ci.addBudget(1024)
		// 真实时间心跳：cover 空闲计时与 AfterFunc 使用真实时钟，必须按真实时间推进。
		time.Sleep(time.Millisecond)
	}

	mu.Lock()
	count := len(injected)
	mu.Unlock()
	require.Zero(t, count, "expected 0 cover frames during active streaming, got %d", count)

	// 空闲期：等定时器按 IdleTimeout 触发；第一次触发可能因离最后一条真实数据不足
	// IdleTimeout 而顺延。
	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(injected) > 0
	}, 3*time.Second, 10*time.Millisecond, "expected cover frames after idle period")

	// 在锁下快照：注入回调会 append 共享切片，而跨 t.Fatalf 持锁会让锁永远不释放。
	mu.Lock()
	frames := slices.Clone(injected)
	mu.Unlock()

	for _, f := range frames {
		require.Equal(t, protocol.FrameCOVER, f.Type, "expected COVER frame, got %v", f.Type)
		bytespool.MustPut(f.Payload)
	}
}

func TestCoverInjectorFrameSizeRange(t *testing.T) {
	ci := &coverInjector{
		cfg: Cover{MinSize: 128, MaxSize: 1500},
	}

	minSize, maxSize := ci.coverFrameSizeRange()
	require.Equal(t, 128, minSize, "initial minSize = %d, want 128 (= cfg.MinSize)", minSize)
	require.Equal(t, 509, maxSize, "initial maxSize = %d, want 509", maxSize)

	ci.totalSent.Store(1 << 20)
	minSize, maxSize = ci.coverFrameSizeRange()
	require.Equal(t, 512, minSize, "at 1MB minSize = %d, want 512", minSize)
	require.Equal(t, 1500, maxSize, "at 1MB maxSize = %d, want cfg.MaxSize 1500", maxSize)

	ci.totalSent.Store(10 << 20)
	minSize, maxSize = ci.coverFrameSizeRange()
	require.Equal(t, 512, minSize, "at 10MB minSize = %d, want 512 (capped)", minSize)
	require.Equal(t, 1500, maxSize, "at 10MB maxSize = %d, want cfg.MaxSize 1500 (capped)", maxSize)
}

func TestCoverInjectorFrameSizeRangeRespectsConfig(t *testing.T) {
	ci := &coverInjector{
		cfg: Cover{MinSize: 256, MaxSize: 8192},
	}

	minSize, maxSize := ci.coverFrameSizeRange()
	require.Equal(t, 256, minSize, "initial minSize = %d, want cfg.MinSize 256", minSize)
	require.Equal(t, 2462, maxSize, "initial maxSize = %d, want 2462", maxSize)

	ci.totalSent.Store(1 << 20)
	minSize, maxSize = ci.coverFrameSizeRange()
	require.Equal(t, 2478, minSize, "at 1MB minSize = %d, want 2478", minSize)
	require.Equal(t, 8192, maxSize, "at 1MB maxSize = %d, want cfg.MaxSize 8192", maxSize)
}

func TestCoverInjectorKeepsInjectingAfterLargeTraffic(t *testing.T) {
	var injected []protocol.Frame
	var mu sync.Mutex
	closed := atomic.Bool{}

	ci := newCoverInjector(Cover{
		BudgetRatio: 0.10,
		IdleTimeout: 50,
		MinSize:     64,
		MaxSize:     512,
		BudgetCap:   1 << 20,
	}, func(f protocol.Frame) error {
		mu.Lock()
		injected = append(injected, f)
		mu.Unlock()
		return nil
	}, func() bool { return closed.Load() })
	require.NotNil(t, ci, "expected non-nil coverInjector")
	defer ci.stop()

	for i := range 3200 {
		ci.addBudget(1024)
		_ = i
	}
	require.False(t, ci.stopped.Load(), "cover injector unexpectedly stopped")

	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(injected) > 0
	}, 300*time.Millisecond, 10*time.Millisecond, "expected cover frames after idle period")
	mu.Lock()
	countFirst := len(injected)
	mu.Unlock()
	require.Positive(t, countFirst, "expected cover frames after idle period")

	for i := range 3000 {
		ci.addBudget(1024)
		_ = i
	}
	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(injected) > countFirst
	}, 300*time.Millisecond, 10*time.Millisecond, "cover frames stopped after large traffic: before=%d", countFirst)
	mu.Lock()
	countAfter := len(injected)
	mu.Unlock()
	require.Greater(t, countAfter, countFirst, "cover frames stopped after large traffic: before=%d, after=%d", countFirst, countAfter)

	mu.Lock()
	for _, f := range injected {
		bytespool.MustPut(f.Payload)
	}
	mu.Unlock()
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (lb *lockedBuffer) Write(p []byte) (int, error) {
	lb.mu.Lock()
	defer lb.mu.Unlock()
	return lb.buf.Write(p)
}

func (lb *lockedBuffer) Flush() {}

func (lb *lockedBuffer) Snapshot() []byte {
	lb.mu.Lock()
	defer lb.mu.Unlock()
	out := make([]byte, lb.buf.Len())
	copy(out, lb.buf.Bytes())
	return out
}

func TestBatchShaperConcurrentFlushNoNonceDesync(t *testing.T) {
	const rounds = 20
	const goroutines = 4
	const pushesPerGoroutine = 50
	const payloadSize = 64

	masterKey, err := easycrypto.DeriveMasterKey("concurrent-flush-test-key")
	require.NoError(t, err)
	salt := []byte("1234567890123456")
	endpoint := "/v3/tcp"

	totalPushes := goroutines * pushesPerGoroutine

	for round := range rounds {
		t.Run(fmt.Sprintf("round_%d", round), func(t *testing.T) {
			sk, err := easycrypto.NewStreamKeys(masterKey, salt, endpoint)
			require.NoError(t, err)

			out := &lockedBuffer{}
			bs := New(newTestWriter(t, sk, out), Config{
				BatchWindowMS: 1,
				BudgetRatio:   0.5,
				IdleTimeout:   5,
				MinSize:       64,
				MaxSize:       512,
				BudgetCap:     1 << 20,
			})

			var wg sync.WaitGroup
			for g := range goroutines {
				wg.Add(1)
				go func(gid int) {
					defer wg.Done()
					for i := range pushesPerGoroutine {
						seq := uint32(gid*pushesPerGoroutine + i)
						payload := make([]byte, payloadSize)
						binary.BigEndian.PutUint32(payload[:4], seq)
						if err := bs.PushData(payload); err != nil {
							assert.NoError(t, err, "PushData failed (goroutine %d, push %d)", gid, i)
							return
						}
					}
				}(g)
			}
			wg.Wait()

			{
				err := bs.Flush()
				require.NoError(t, err, "Flush failed")
			}
			{
				err := bs.Close()
				require.NoError(t, err, "Close failed")
			}

			rr := newTestReader(t, sk, bytes.NewReader(out.Snapshot()))

			seenSeqs := make(map[uint32]bool, totalPushes)
			recordCount := 0
			for {
				plaintext, err := rr.ReadRecord()
				if errors.Is(err, io.EOF) {
					break
				}
				require.NoError(t, err, "record %d decrypt failed", recordCount)
				recordCount++

				remaining := plaintext
				for len(remaining) > 0 {
					frame, n, err := protocol.DecodeFrame(remaining)
					require.NoError(t, err, "decode frame failed in record %d", recordCount-1)
					remaining = remaining[n:]
					if frame.Type == protocol.FrameDATA && len(frame.Payload) >= 4 {
						seq := binary.BigEndian.Uint32(frame.Payload[:4])
						require.False(t, seenSeqs[seq], "duplicate sequence number %d in round %d", seq, round)
						seenSeqs[seq] = true
					}
				}
			}

			require.Positive(t, recordCount, "no records decrypted in round %d", round)

			for i := range totalPushes {
				require.True(t, seenSeqs[uint32(i)], "missing sequence number %d in round %d (got %d/%d)", i, round, len(seenSeqs), totalPushes)
			}
		})
	}
}

type blockingWriter struct {
	inner      *lockedBuffer
	blocked    chan struct{}
	release    chan struct{}
	writeCount atomic.Int64
	blockOnce  sync.Once
}

func newBlockingWriter() *blockingWriter {
	return &blockingWriter{
		inner:   &lockedBuffer{},
		blocked: make(chan struct{}),
		release: make(chan struct{}),
	}
}

func (bw *blockingWriter) Write(p []byte) (int, error) {
	bw.writeCount.Add(1)
	bw.blockOnce.Do(func() { close(bw.blocked) })
	<-bw.release
	return bw.inner.Write(p)
}

func (bw *blockingWriter) Flush() {}

type countingWriter struct {
	inner  *lockedBuffer
	writes atomic.Int64
}

func (cw *countingWriter) Write(p []byte) (int, error) {
	cw.writes.Add(1)
	return cw.inner.Write(p)
}

func (cw *countingWriter) Flush() {}

func TestBatchShaperOnTimerInFlightDuringClose(t *testing.T) {
	masterKey, err := easycrypto.DeriveMasterKey("close-race-on-timer")
	require.NoError(t, err)
	salt := []byte("1234567890123456")
	endpoint := "/v3/tcp"
	sk, err := easycrypto.NewStreamKeys(masterKey, salt, endpoint)
	require.NoError(t, err)

	bw := newBlockingWriter()
	rw := newTestWriter(t, sk, bw)
	bs := New(rw, Config{BatchWindowMS: 2})

	payload := make([]byte, 256)
	{
		err := bs.PushData(payload)
		require.NoError(t, err)
	}

	select {
	case <-bw.blocked:
	case <-time.After(5 * time.Second):
		require.Fail(t, "timeout waiting for onTimer to fire")
	}

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- bs.Close()
	}()

	select {
	case err := <-closeDone:
		require.Failf(t, "Close returned before onTimer was released", "err: %v", err)
	case <-time.After(50 * time.Millisecond):
	}

	close(bw.release)

	select {
	case err := <-closeDone:
		require.NoError(t, err, "Close returned error")
	case <-time.After(5 * time.Second):
		require.Fail(t, "timeout waiting for Close to complete")
	}

	writesBefore := bw.writeCount.Load()
	require.Never(t, func() bool {
		return bw.writeCount.Load() != writesBefore
	}, 100*time.Millisecond, time.Millisecond, "write after Close(): before=%d", writesBefore)
	got := bw.writeCount.Load()
	require.Equal(t, writesBefore, got, "write after Close(): before=%d, after=%d", writesBefore, got)

	require.Positive(t, bw.writeCount.Load(), "expected at least one WriteRecord call")
	rr := newTestReader(t, sk, bytes.NewReader(bw.inner.Snapshot()))
	plaintext, err := rr.ReadRecord()
	require.NoError(t, err, "failed to decrypt record")
	require.NotEmpty(t, plaintext, "expected non-empty plaintext")
	frame, _, err := protocol.DecodeFrame(plaintext)
	require.NoError(t, err, "failed to read frame")
	require.Equal(t, protocol.FrameDATA, frame.Type, "expected DATA frame, got %v", frame.Type)
	require.Len(t, frame.Payload, len(payload), "payload size mismatch: got %d, want %d", len(frame.Payload), len(payload))
}

func TestBatchShaperCoverInjectInFlightDuringClose(t *testing.T) {
	masterKey, err := easycrypto.DeriveMasterKey("close-race-cover")
	require.NoError(t, err)
	salt := []byte("1234567890123456")
	endpoint := "/v3/tcp"
	sk, err := easycrypto.NewStreamKeys(masterKey, salt, endpoint)
	require.NoError(t, err)

	bw := newBlockingWriter()
	rw := newTestWriter(t, sk, bw)
	// cover 空闲阈值拉到 10s：要的是手动注入的 COVER 帧触发冲刷，
	// 否则后台注入器抢先冲刷会让 PushData 同步阻塞，走不到"冲刷在飞时"这个窗口。
	bs := New(rw, Config{BatchWindowMS: 10000, IdleTimeout: 10000})
	bsImpl := bs.(*batchShaper)

	// 载荷压在批处理阈值下方 100 字节：手动注入的 COVER 帧（256+帧头=259）正好把记录推过阈值，
	// 让 injectCoverFrame 在写锁上阻塞。
	bigPayload := make([]byte, bsImpl.flushThreshold-protocol.FrameHeaderSize-100)
	{
		err := bs.PushData(bigPayload)
		require.NoError(t, err)
	}

	coverPayload := bytespool.Get(256)[:256]
	coverFrame := protocol.Frame{
		Type:    protocol.FrameCOVER,
		Length:  256,
		Payload: coverPayload,
	}

	go func() {
		_ = bsImpl.injectCoverFrame(coverFrame)
	}()

	select {
	case <-bw.blocked:
	case <-time.After(5 * time.Second):
		require.Fail(t, "timeout waiting for cover inject to trigger WriteRecord")
	}

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- bs.Close()
	}()

	select {
	case err := <-closeDone:
		require.Failf(t, "Close returned before cover inject was released", "err: %v", err)
	case <-time.After(50 * time.Millisecond):
	}

	close(bw.release)

	select {
	case err := <-closeDone:
		require.NoError(t, err, "Close returned error")
	case <-time.After(5 * time.Second):
		require.Fail(t, "timeout waiting for Close to complete")
	}

	writesBefore := bw.writeCount.Load()
	require.Never(t, func() bool {
		return bw.writeCount.Load() != writesBefore
	}, 100*time.Millisecond, time.Millisecond, "write after Close(): before=%d", writesBefore)
	got := bw.writeCount.Load()
	require.Equal(t, writesBefore, got, "write after Close(): before=%d, after=%d", writesBefore, got)

	require.Positive(t, bw.writeCount.Load(), "expected at least one WriteRecord call")
}

func TestBatchShaperNoWriteAfterClose(t *testing.T) {
	masterKey, err := easycrypto.DeriveMasterKey("no-write-after-close")
	require.NoError(t, err)
	salt := []byte("1234567890123456")
	endpoint := "/v3/tcp"
	payload := make([]byte, 256)

	for i := range 100 {
		sk, err := easycrypto.NewStreamKeys(masterKey, salt, endpoint)
		require.NoError(t, err)

		cw := &countingWriter{inner: &lockedBuffer{}}
		rw := newTestWriter(t, sk, cw)
		bs := New(rw, Config{BatchWindowMS: 1})

		{
			err := bs.PushData(payload)
			require.NoError(t, err, "PushData failed at iteration %d", i)
		}
		{
			err := bs.Close()
			require.NoError(t, err, "Close failed at iteration %d", i)
		}

		writesAfter := cw.writes.Load()
		require.Never(t, func() bool {
			return cw.writes.Load() != writesAfter
		}, 10*time.Millisecond, time.Millisecond, "write after close at iteration %d: before=%d", i, writesAfter)
		got := cw.writes.Load()
		require.Equal(t, writesAfter, got, "write after close at iteration %d: before=%d, after=%d", i, writesAfter, got)
	}
}

// TestBatchShaperPushDuringClosePreflush 固定"Push 返回 nil 即已接受"：预冲刷在 bs.mu
// 外做 I/O 时 Close 可能已经走完，此时追加的帧必须回报 ErrClosed，不能静默丢弃。
func TestBatchShaperPushDuringClosePreflush(t *testing.T) {
	masterKey, err := easycrypto.DeriveMasterKey("push-during-close")
	require.NoError(t, err)
	sk, err := easycrypto.NewStreamKeys(masterKey, []byte("1234567890123456"), "/v3/tcp")
	require.NoError(t, err)

	bw := newBlockingWriter()
	bs := New(newTestWriter(t, sk, bw), Config{BatchWindowMS: 10000})
	impl := bs.(*batchShaper)

	// 首帧压在批处理阈值下方，使下一帧只能靠预冲刷（len+frameSize > ceiling）进入 I/O。
	filler := make([]byte, impl.flushThreshold-protocol.FrameHeaderSize-100)
	{
		err := bs.PushData(filler)
		require.NoError(t, err, "PushData(filler)")
	}

	// 7KB 帧让 len(plaintext)+frameSize 跨过 recordCeiling，预冲刷随后阻塞在写锁上。
	pushes := make(chan error, 1)
	go func() {
		pushes <- bs.PushData(make([]byte, 7000))
	}()

	select {
	case <-bw.blocked:
	case <-time.After(5 * time.Second):
		require.Fail(t, "timeout waiting for the preflush to reach the writer")
	}

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- bs.Close()
	}()

	// 等 Close 置位 closing：预冲刷返回后必须据此拒绝追加，而不是继续分配缓冲。
	require.Eventually(t, func() bool {
		return impl.closing.Load()
	}, 5*time.Second, time.Millisecond, "timeout waiting for Close to mark the shaper closing")

	close(bw.release)

	select {
	case err := <-pushes:
		require.ErrorIs(t, err, ErrClosed, "PushData during Close = %v, want ErrClosed", err)
	case <-time.After(5 * time.Second):
		require.Fail(t, "timeout waiting for PushData to return")
	}

	select {
	case err := <-closeDone:
		require.NoError(t, err, "Close returned error")
	case <-time.After(5 * time.Second):
		require.Fail(t, "timeout waiting for Close to complete")
	}

	impl.mu.Lock()
	defer impl.mu.Unlock()
	require.Nil(t, impl.plaintext, "plaintext buffer still held after Close: len=%d", len(impl.plaintext))
}

func TestIsClosedStreamError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "wrapped http2 stream closed",
			err:  fmt.Errorf("crypto: write record: %w", errors.New("http2: stream closed")),
			want: true,
		},
		{
			name: "wrapped io.ErrClosedPipe",
			err:  fmt.Errorf("wrapped: %w", io.ErrClosedPipe),
			want: true,
		},
		{
			name: "net.ErrClosed",
			err:  net.ErrClosed,
			want: true,
		},
		{
			name: "plain error",
			err:  errors.New("boom"),
			want: false,
		},
		{
			name: "nil",
			err:  nil,
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			{
				got := isClosedStreamError(tt.err)
				require.Equal(t, tt.want, got, "isClosedStreamError(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}

func newTestWriter(t *testing.T, sk *easycrypto.StreamKeys, w io.Writer) *easycrypto.RecordWriter {
	t.Helper()
	rw, err := sk.NewWriter(w, easycrypto.DirC2S, protocol.MethodAES256GCM)
	require.NoError(t, err)
	return rw
}

func newTestReader(t *testing.T, sk *easycrypto.StreamKeys, r io.Reader) *easycrypto.RecordReader {
	t.Helper()
	rr, err := sk.NewRecordReader(r, easycrypto.DirC2S, protocol.MethodAES256GCM)
	require.NoError(t, err)
	return rr
}

// 除 FrameCOVER 之外，PushFrame 返回后调用方可以立刻复用载荷缓冲。
// handler/udp.go 与 proxy/stream.go 的 UDPExchange.Send 用 NewFrameWithPayload 直接包装调用方缓冲，
// 若整形器把载荷留到 flush 之后才读或当作池缓冲归还，会安静地造成跨流数据污染。
func TestPushFrameDoesNotRetainCallerPayload(t *testing.T) {
	masterKey, err := easycrypto.DeriveMasterKey("batch-payload-ownership")
	require.NoError(t, err)
	sk, err := easycrypto.NewStreamKeys(masterKey, []byte("1234567890123456"), "/v3/udp")
	require.NoError(t, err)

	var out bytes.Buffer
	bs := New(newTestWriter(t, sk, &out), Config{BatchWindowMS: 1000})
	t.Cleanup(func() { _ = bs.Close() })

	payload := make([]byte, 1400)
	for i := range payload {
		payload[i] = 0x5A
	}
	frame := protocol.NewFrameWithPayload(protocol.FrameDATAGRAM, payload)
	{
		err := bs.PushFrame(frame)
		require.NoError(t, err, "PushFrame")
	}

	for i := range payload {
		payload[i] = 0xA5
	}

	{
		err := bs.Close()
		require.NoError(t, err)
	}

	rr := newTestReader(t, sk, &out)
	got, err := rr.ReadRecord()
	require.NoError(t, err)
	decoded, _, err := protocol.DecodeFrame(got)
	require.NoError(t, err)
	require.Equal(t, protocol.FrameDATAGRAM, decoded.Type, "frame type = %d, want DATAGRAM", decoded.Type)
	for i, b := range decoded.Payload {
		require.Equal(t, byte(0x5A), b, "载荷第 %d 字节 = %#x, want 0x5a：PushFrame 保留了调用方的缓冲，"+
			"调用方按契约覆写它造成了数据污染", i, b)
	}
}

// 排空 writeNext 到 writeSeq 必须与置 writeClosed 同处 writeMu 临界区：定时器可能在 closing
// 置位前换出缓冲区并分配好 seq，那条记录会走进 writeRecordInOrder 的丢弃分支被静默扔掉。
// 这是一条压测而非确定性复现，本地通过不能证明旧代码正确。
func TestCloseFlushesEveryAllocatedSequence(t *testing.T) {
	const rounds = 50
	const goroutines = 4
	const pushesPerGoroutine = 40
	const payloadSize = 64

	masterKey, err := easycrypto.DeriveMasterKey("close-drains-allocated-seqs")
	require.NoError(t, err)

	totalPushes := goroutines * pushesPerGoroutine

	for round := range rounds {
		t.Run(fmt.Sprintf("round_%d", round), func(t *testing.T) {
			sk, err := easycrypto.NewStreamKeys(masterKey, []byte("1234567890123456"), "/v3/tcp")
			require.NoError(t, err)
			out := &lockedBuffer{}
			bs := New(newTestWriter(t, sk, out), Config{
				// 1ms 窗口让定时器冲刷与 Close 频繁交错，正是缺陷的触发条件。
				BatchWindowMS: 1,
				BudgetRatio:   0.5,
				IdleTimeout:   5,
				MinSize:       64,
				MaxSize:       512,
				BudgetCap:     1 << 20,
			})

			var wg sync.WaitGroup
			for g := range goroutines {
				wg.Add(1)
				go func(gid int) {
					defer wg.Done()
					for i := range pushesPerGoroutine {
						seq := uint32(gid*pushesPerGoroutine + i)
						payload := make([]byte, payloadSize)
						binary.BigEndian.PutUint32(payload[:4], seq)
						if err := bs.PushData(payload); err != nil {
							assert.NoError(t, err, "PushData failed (goroutine %d, push %d)", gid, i)
							return
						}
						// 并发 flush 让多条记录同时竞争 writeMu，放大与 Close 交错的窗口。
						if i%8 == 0 {
							if err := bs.Flush(); err != nil {
								assert.NoError(t, err, "Flush failed (goroutine %d)", gid)
								return
							}
						}
					}
				}(g)
			}
			wg.Wait()

			{
				err := bs.Close()
				require.NoError(t, err, "Close failed")
			}

			rr := newTestReader(t, sk, bytes.NewReader(out.Snapshot()))
			seenSeqs := make(map[uint32]bool, totalPushes)
			recordCount := 0
			for {
				plaintext, err := rr.ReadRecord()
				if errors.Is(err, io.EOF) {
					break
				}
				require.NoError(t, err, "record %d decrypt failed", recordCount)
				recordCount++

				remaining := plaintext
				for len(remaining) > 0 {
					frame, n, err := protocol.DecodeFrame(remaining)
					require.NoError(t, err, "decode frame failed in record %d", recordCount-1)
					remaining = remaining[n:]
					if frame.Type == protocol.FrameDATA && len(frame.Payload) >= 4 {
						seenSeqs[binary.BigEndian.Uint32(frame.Payload[:4])] = true
					}
				}
			}

			require.Positive(t, recordCount, "no records decrypted in round %d: Close dropped an allocated sequence", round)
			for i := range totalPushes {
				require.True(t, seenSeqs[uint32(i)], "sequence %d missing in round %d: a record was dropped before writeClosed", i, round)
			}
		})
	}
}

// 关闭后必须返回可区分的错误：调用方（如 UDPExchange.Send）不能把"帧被丢弃"
// 当成发送成功。
func TestClosedShaperRejectsFrames(t *testing.T) {
	masterKey, err := easycrypto.DeriveMasterKey("closed-shaper-rejects-frames")
	require.NoError(t, err)
	sk, err := easycrypto.NewStreamKeys(masterKey, []byte("1234567890123456"), "/v3/udp")
	require.NoError(t, err)

	bs := New(newTestWriter(t, sk, &lockedBuffer{}), Config{})
	{
		err := bs.Close()
		require.NoError(t, err, "Close")
	}
	{
		err := bs.PushData([]byte("x"))
		require.ErrorIs(t, err, ErrClosed, "PushData after Close = %v, want ErrClosed", err)
	}
	{
		err := bs.PushFrame(protocol.NewFrameDATAGRAM([]byte("x")))
		require.ErrorIs(t, err, ErrClosed, "PushFrame after Close = %v, want ErrClosed", err)
	}
}
