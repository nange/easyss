package crypto

import (
	"errors"
	"fmt"
	"io"

	"github.com/nange/easyss/v3/protocol"
	"github.com/nange/easyss/v3/stats"
	"github.com/nange/easyss/v3/util/bytespool"
)

const (
	// MaxCipherRecordSize 是解码侧上限，按 protocol.MaxReadRecordPlaintext 加 AEAD 标签推导，
	// 必须继续接受旧对端发来的满 64KB 明文；写入侧另由 MaxWriteRecordPlaintext 限定。
	MaxCipherRecordSize = protocol.MaxReadRecordPlaintext + 16 // 最大明文 + AEAD 认证标签
)

// ErrRecordAuthFailed 表示记录无法通过认证：对端没有主密钥（口令不符）或记录被篡改。
// 服务端据此把"解密失败"与超时/帧格式错误区分开，只有前者能证明有人在猜口令。
var ErrRecordAuthFailed = errors.New("crypto: record authentication failed")

// RecordWriteStatus 描述一次 WriteRecord 对底层 writer 的写入进度分类。
type RecordWriteStatus uint8

const (
	// RecordWriteNotAttempted 表示校验或加密在调用底层 Write 前失败：确定 0 字节写出，
	// 但这是本地写前失败，不是可重试的传输写失败。
	RecordWriteNotAttempted RecordWriteStatus = iota
	// RecordWriteNone 表示底层 writer 明确返回 n==0 与非 nil 错误：确定没有记录字节写出。
	RecordWriteNone
	// RecordWritePartial 表示底层 writer 已接收 0<n<Total 字节并返回错误：记录可能已部分送达。
	RecordWritePartial
	// RecordWriteFull 表示底层 writer 声称接收全部 Total 字节但返回错误：结果仍失败。
	RecordWriteFull
	// RecordWriteInvalid 表示写入结果违反 io.Writer 契约或是短写归一失败（n<0、n>Total、
	// err==nil 的短写，或错误链含 io.ErrShortWrite），其字节数不可作为可信进度。
	RecordWriteInvalid
)

func (s RecordWriteStatus) String() string {
	switch s {
	case RecordWriteNotAttempted:
		return "not-attempted"
	case RecordWriteNone:
		return "none"
	case RecordWritePartial:
		return "partial"
	case RecordWriteFull:
		return "full"
	case RecordWriteInvalid:
		return "invalid"
	default:
		return fmt.Sprintf("RecordWriteStatus(%d)", uint8(s))
	}
}

// RecordWriteError 表示一条记录没有完整写出。Written 是底层 writer 报告已接收的记录字节数，
// Total 是整条记录长度（写前失败为 0）；Status 是进度分类，Cause 是原始或归一化原因。
// Status 为 RecordWriteInvalid 时 Written 已被截到 [0,Total]，仅供诊断，不能证明送达进度。
type RecordWriteError struct {
	Written int
	Total   int
	Status  RecordWriteStatus
	Cause   error
}

func (e *RecordWriteError) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Status == RecordWriteNotAttempted {
		return fmt.Sprintf("crypto: write record failed before write: %v", e.Cause)
	}
	return fmt.Sprintf("crypto: write record failed: %d of %d bytes accepted (status %s): %v",
		e.Written, e.Total, e.Status, e.Cause)
}

func (e *RecordWriteError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// ConfirmedZero 报告错误是否证明本次没有记录字节被底层 writer 接收。只有底层 writer 明确
// 返回 n==0 且带非 nil 错误时为真；写前失败（即使也是 0 字节）、短写、非法计数和部分写都不算。
func (e *RecordWriteError) ConfirmedZero() bool {
	return e != nil && e.Status == RecordWriteNone
}

type RecordWriter struct {
	w        io.Writer
	enc      Encryptor
	counter  *CounterNonce
	aad      []byte
	maxPlain int
}

type recordFlusher interface {
	Flush()
}

func NewRecordWriter(w io.Writer, enc Encryptor, counter *CounterNonce, aad []byte) *RecordWriter {
	return &RecordWriter{
		w:        w,
		enc:      enc,
		counter:  counter,
		aad:      aad,
		maxPlain: protocol.MaxWriteRecordPlaintext,
	}
}

// 长度前缀与密文必须一次写出：net/http 的 h2 transport 对每次 body Read 都 WriteData + flush，
// 拆成两次写会多出 DATA 帧与 TLS 记录，也扰动 shaper 按 64KB 档位对齐的尺寸。
func (rw *RecordWriter) WriteRecord(plaintext []byte) error {
	if len(plaintext) > rw.maxPlain {
		return &RecordWriteError{Cause: fmt.Errorf("crypto: plaintext exceeds max %d bytes", rw.maxPlain)}
	}

	nonce := rw.counter.Next()

	cipherLen := len(plaintext) + rw.enc.Overhead()
	if cipherLen > 0xFFFFFF {
		return &RecordWriteError{Cause: fmt.Errorf("crypto: ciphertext too large: %d bytes", cipherLen)}
	}

	buf := bytespool.Get(protocol.MaxCipherLenSize + cipherLen)
	// 密文必须与前缀共用同一块池缓冲，record 也必须切自 buf 而非回传的 ciphertext——
	// 后者只保证长度，Seal 若另分配过就会写出去残留数据。
	ciphertext, err := rw.enc.EncryptInto(
		buf[protocol.MaxCipherLenSize:protocol.MaxCipherLenSize], plaintext, rw.aad, nonce[:])
	if err != nil {
		bytespool.MustPut(buf)
		return &RecordWriteError{Cause: fmt.Errorf("crypto: encrypt record: %w", err)}
	}

	record := buf[:protocol.MaxCipherLenSize+len(ciphertext)]
	record[0] = byte(cipherLen >> 16)
	record[1] = byte(cipherLen >> 8)
	record[2] = byte(cipherLen)

	writeErr := writeFully(rw.w, record)
	bytespool.MustPut(buf)
	if writeErr != nil {
		return writeErr
	}

	stats.RecordBytesSent(len(record))
	stats.RecordRecordWritten()

	return nil
}

// writeFully 单次写出 p 并返回带进度的写入结果（nil 表示完整写出）。底层返回 err==nil 的短写
// 归一为 io.ErrShortWrite；n 越界、短写未带错误或错误链含 io.ErrShortWrite 时状态为
// RecordWriteInvalid，Written 截到 [0,len(p)] 仅作诊断，不能作为进度证明。
func writeFully(w io.Writer, p []byte) *RecordWriteError {
	n, err := w.Write(p)
	total := len(p)
	if n < 0 || n > total {
		written := min(max(n, 0), total)
		cause := err
		if cause == nil {
			cause = io.ErrShortWrite
		} else if !errors.Is(cause, io.ErrShortWrite) {
			cause = fmt.Errorf("%w: %w", io.ErrShortWrite, cause)
		}
		return &RecordWriteError{Written: written, Total: total, Status: RecordWriteInvalid, Cause: cause}
	}
	if err != nil {
		status := RecordWritePartial
		if errors.Is(err, io.ErrShortWrite) {
			status = RecordWriteInvalid
		} else if n == total {
			status = RecordWriteFull
		} else if n == 0 {
			status = RecordWriteNone
		}
		return &RecordWriteError{Written: n, Total: total, Status: status, Cause: err}
	}
	if n != total {
		return &RecordWriteError{Written: n, Total: total, Status: RecordWriteInvalid, Cause: io.ErrShortWrite}
	}
	return nil
}

// Flush 在底层写入器支持刷新时立即触发一次（例如带 4KB bufio 缓冲的 HTTP/2
// ResponseWriter）。WriteRecord 不会自动 flush，调用方（shaper）负责在小记录后调用它。
func (rw *RecordWriter) Flush() {
	if flusher, ok := rw.w.(recordFlusher); ok {
		flusher.Flush()
	}
}

type RecordReader struct {
	r       io.Reader
	enc     Encryptor
	counter *CounterNonce
	aad     []byte
}

func NewRecordReader(r io.Reader, enc Encryptor, counter *CounterNonce, aad []byte) *RecordReader {
	return &RecordReader{
		r:       r,
		enc:     enc,
		counter: counter,
		aad:     aad,
	}
}

func (rr *RecordReader) ReadRecord() ([]byte, error) {
	var lenBuf [protocol.MaxCipherLenSize]byte
	if _, err := io.ReadFull(rr.r, lenBuf[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.EOF
		}
		return nil, fmt.Errorf("crypto: read cipher_len: %w", err)
	}

	cipherLen := int(lenBuf[0])<<16 | int(lenBuf[1])<<8 | int(lenBuf[2])
	if cipherLen == 0 {
		return nil, fmt.Errorf("crypto: zero-length ciphertext")
	}
	if cipherLen > MaxCipherRecordSize {
		return nil, fmt.Errorf("crypto: ciphertext exceeds max %d, got %d", MaxCipherRecordSize, cipherLen)
	}

	ciphertext := bytespool.Get(cipherLen)
	if _, err := io.ReadFull(rr.r, ciphertext); err != nil {
		bytespool.MustPut(ciphertext)
		return nil, fmt.Errorf("crypto: read ciphertext: %w", err)
	}

	nonce := rr.counter.Next()
	plaintext, err := rr.enc.Decrypt(ciphertext, rr.aad, nonce[:])
	bytespool.MustPut(ciphertext)
	if err != nil {
		// 只把 AEAD 失败标成 sentinel：调用方（服务端）据此区分"对方没有主密钥"与
		// 超时/帧格式错误，前者才说明有人在线猜口令。
		return nil, fmt.Errorf("crypto: decrypt record: %w", fmt.Errorf("%w: %v", ErrRecordAuthFailed, err))
	}

	stats.RecordBytesRecv(protocol.MaxCipherLenSize + cipherLen)

	return plaintext, nil
}
