package kuznec

import (
	"bytes"
	"crypto/cipher"
	"encoding/binary"
	"testing"
)

// Предел длины сообщения обычного CTR-ACPKM (RFC 8645): m_max = n*2^(c-1) бит.
// По умолчанию пакет допускает счётчик целиком (n*2^c бит), с опцией
// WithRFC8645Limit - только его нижнюю половину. Сообщение длиннее 2^31 блоков
// не отправить, поэтому тесты переставляют счётчик вплотную к пределу.

var acpkmLimitCiphers = []struct {
	name string
	new  func([]byte) (cipher.Block, error)
	n    int
}{
	{"kuznechik", NewCipher, 16},
	{"magma", NewMagma, 8},
}

// limitedStream создаёт поток с c = 32 битами счётчика (ICN из n-4 байт),
// секциями по четыре блока и счётчиком, после которого до значения 2^31
// остаётся remaining блоков.
func limitedStream(t *testing.T, new func([]byte) (cipher.Block, error), n int, rfc bool, remaining int) *ctrACPKM {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(7*i + 1)
	}
	icn := make([]byte, n-4)
	var opts []CTRACPKMOption
	if rfc {
		opts = append(opts, WithRFC8645Limit())
	}
	s, err := NewCTRACPKMWith(new, key, icn, 4*n, opts...)
	if err != nil {
		t.Fatal(err)
	}
	st := s.(*ctrACPKM)
	binary.BigEndian.PutUint32(st.ctr[len(st.ctr)-4:], uint32(1<<31)-uint32(remaining))
	return st
}

func acpkmPanic(f func()) (pv any) {
	defer func() { pv = recover() }()
	f()
	return nil
}

func TestCTRACPKMRFCLimitBoundary(t *testing.T) {
	for _, c := range acpkmLimitCiphers {
		const remaining = 5
		s := limitedStream(t, c.new, c.n, true, remaining)
		buf := make([]byte, remaining*c.n)

		// Ровно remaining блоков помещается, в том числе по частям.
		if pv := acpkmPanic(func() { s.XORKeyStream(buf[:remaining*c.n-3], buf[:remaining*c.n-3]) }); pv != nil {
			t.Fatalf("%s: паника до предела: %v", c.name, pv)
		}
		if pv := acpkmPanic(func() { s.XORKeyStream(buf[:3], buf[:3]) }); pv != nil {
			t.Fatalf("%s: паника на последнем байте предела: %v", c.name, pv)
		}
		// Следующий байт уже за пределом m_max, и это не стирается.
		for i := 0; i < 3; i++ {
			if pv := acpkmPanic(func() { s.XORKeyStream(buf[:1], buf[:1]) }); pv != ErrMessageTooLong {
				t.Fatalf("%s: за пределом (вызов %d): %v, want ErrMessageTooLong", c.name, i+1, pv)
			}
		}
	}
}

// Без опции поведение прежнее: счётчик допускается целиком.
func TestCTRACPKMDefaultAllowsWholeCounter(t *testing.T) {
	for _, c := range acpkmLimitCiphers {
		s := limitedStream(t, c.new, c.n, false, 5)
		buf := make([]byte, 40*c.n) // далеко за 2^31, но до 2^32 блоков
		if pv := acpkmPanic(func() { s.XORKeyStream(buf, buf) }); pv != nil {
			t.Errorf("%s: без WithRFC8645Limit паника за половиной счётчика: %v", c.name, pv)
		}
	}
}

// Ниже предела опция ничего не меняет: тот же шифртекст, в том числе на
// границах секций и при замене ключа ACPKM.
func TestCTRACPKMRFCLimitDoesNotChangeOutput(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(3*i + 5)
	}
	for _, c := range acpkmLimitCiphers {
		icn := make([]byte, c.n/2)
		msg := make([]byte, 20*c.n+3)
		for i := range msg {
			msg[i] = byte(i * 11)
		}
		plain, err := NewCTRACPKMWith(c.new, key, icn, 4*c.n)
		if err != nil {
			t.Fatal(err)
		}
		strict, err := NewCTRACPKMWith(c.new, key, icn, 4*c.n, WithRFC8645Limit())
		if err != nil {
			t.Fatal(err)
		}
		a, b := make([]byte, len(msg)), make([]byte, len(msg))
		plain.XORKeyStream(a, msg)
		strict.XORKeyStream(b, msg)
		if !bytes.Equal(a, b) {
			t.Errorf("%s: WithRFC8645Limit изменила шифртекст", c.name)
		}
	}
}

func TestCTRACPKMRFCLimitOption(t *testing.T) {
	key := make([]byte, 32)
	icn := make([]byte, 12)
	// Опция принимается и обычным конструктором; nil игнорируется.
	s, err := NewCTRACPKM(key, icn, 64, WithRFC8645Limit(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !s.(*ctrACPKM).rfcMax {
		t.Error("NewCTRACPKM не применил WithRFC8645Limit")
	}
	d, err := NewCTRACPKM(key, icn, 64)
	if err != nil {
		t.Fatal(err)
	}
	if d.(*ctrACPKM).rfcMax {
		t.Error("NewCTRACPKM включил предел без опции")
	}
}
