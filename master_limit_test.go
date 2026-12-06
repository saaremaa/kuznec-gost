package kuznec

import (
	"encoding/binary"
	"testing"
)

// RFC 8645, раздел 6.3.1: ACPKM-Master вырабатывает d*l бит ключевого
// материала для l секций при d*l <= n*2^{n/2-1}. Это CTR-ACPKM-Encrypt с
// ICN = 1^{n/2}, поэтому предел составляет половину пространства счётчика:
// старший бит (n/2)-битного счётчика остаётся нулевым. Вместе с размером
// секции N это даёт максимальную длину сообщения
//
//	m_max = N * floor(n * 2^{n/2-1} / d)        (биты; d в битах)
//
// для CBC, CFB и CTR (d = k) и OMAC (d = k + n) в режиме Master. Тесты не могут
// передать 2^29 секций, поэтому они сдвигают счётчик генератора ключей почти
// к пределу и подсчитывают, сколько секций ещё помещается.

// magmaMasterCfg - конфигурация Magma с небольшими секциями: n = 8 байт,
// N = 16 байт (два блока), поэтому секция быстро исчерпывается.
func magmaMasterCfg(freq int) MasterConfig {
	return MasterConfig{SectionSize: 16, KeyFrequency: freq, NewBlock: NewMagma}
}

// setKDFRemaining сдвигает счётчик генератора ключей так, чтобы до предела
// можно было выработать ровно blocks блоков. Magma: c = 32 бита счётчика
// после 32-битного ICN 1^{n/2}; предел - значение счётчика 2^31.
func setKDFRemaining(t *testing.T, kdf *masterKDF, blocks int) {
	t.Helper()
	s := kdf.stream
	if s.incStart != 4 || len(s.ctr) != 8 {
		t.Fatalf("unexpected counter layout: incStart=%d len=%d", s.incStart, len(s.ctr))
	}
	binary.BigEndian.PutUint32(s.ctr[4:], uint32(1<<31)-uint32(blocks))
	s.exhausted = false
}

func TestMasterKDFLimitMagma(t *testing.T) {
	key := make([]byte, MagmaKeySize)
	blk, _ := NewMagma(key)
	const d = 32 // ключевой материал одной секции: ключ Magma, 4 блока
	kdf, err := newMasterKDF(blk, NewMagma, key, 1024, d)
	if err != nil {
		t.Fatal(err)
	}
	defer kdf.close()

	// RFC 8645: не более n*2^{n/2-1}/k = 64*2^31/256 = 2^29 секций. При
	// счётчике на секции 2^29 - 2 помещается ровно ещё две секции.
	setKDFRemaining(t, kdf, 2*(d/MagmaBlockSize))
	for i := 0; i < 2; i++ {
		if _, err := kdf.next(); err != nil {
			t.Fatalf("section %d: %v", i+1, err)
		}
	}
	for i := 0; i < 3; i++ { // и ошибка не исчезает
		if _, err := kdf.next(); err != ErrMessageTooLong {
			t.Fatalf("beyond m_max (call %d): err = %v, want ErrMessageTooLong", i+1, err)
		}
	}
}

// TestMasterKDFLimitIsHalfTheCounter: пространство счётчика составляет
// n/2 = 32 бита, а предел RFC n*2^{n/2-1} бит - это ровно 2^31 блоков.
func TestMasterKDFLimitIsHalfTheCounter(t *testing.T) {
	key := make([]byte, MagmaKeySize)
	blk, _ := NewMagma(key)
	kdf, _ := newMasterKDF(blk, NewMagma, key, 1024, 8) // d = один блок
	defer kdf.close()

	setKDFRemaining(t, kdf, 3)
	for i := 0; i < 3; i++ {
		if _, err := kdf.next(); err != nil {
			t.Fatalf("block %d: %v", i+1, err)
		}
	}
	if _, err := kdf.next(); err != ErrMessageTooLong {
		t.Fatalf("block 4: err = %v, want ErrMessageTooLong", err)
	}
}

// modeProbe - режим Master, готовый принимать данные кусками размером с секцию.
type modeProbe struct {
	name string
	// feed обрабатывает один кусок сообщения и паникует, когда режим
	// отказывается продолжать.
	feed func()
	kdf  *masterKDF
	// blocksPerSection - число блоков генератора ключей, используемых
	// одной секцией.
	blocksPerSection int
}

func chainKDF(src sectionSource) *masterKDF { return src.(*masterChain).kdf }

func masterProbes(t *testing.T) []modeProbe {
	t.Helper()
	key := make([]byte, MagmaKeySize)
	iv := make([]byte, MagmaBlockSize)
	icn := make([]byte, 4)
	piece := make([]byte, 16) // одна секция
	var probes []modeProbe

	cfg := magmaMasterCfg(1024) // 1024 % 32 == 0: d = 32 байта = 4 блока
	s, err := NewCTRACPKMMaster(key, icn, cfg)
	if err != nil {
		t.Fatal(err)
	}
	probes = append(probes, modeProbe{"CTR-ACPKM-Master", func() { s.XORKeyStream(piece, piece) },
		chainKDF(s.(*ctrACPKM).src), 4})

	for _, dec := range []bool{false, true} {
		dec := dec
		m, err := newCBCMaster(key, iv, cfg, dec)
		if err != nil {
			t.Fatal(err)
		}
		name := "CBC-ACPKM-Master encrypt"
		if dec {
			name = "CBC-ACPKM-Master decrypt"
		}
		probes = append(probes, modeProbe{name, func() { m.CryptBlocks(piece, piece) },
			chainKDF(m.(*cbcMaster).cursor.src), 4})

		f, err := newCFBMaster(key, iv, cfg, dec)
		if err != nil {
			t.Fatal(err)
		}
		name = "CFB-ACPKM-Master encrypt"
		if dec {
			name = "CFB-ACPKM-Master decrypt"
		}
		probes = append(probes, modeProbe{name, func() { f.XORKeyStream(piece, piece) },
			chainKDF(f.(*cfbMaster).cursor.src), 4})
	}

	// OMAC: ключевой материал секции состоит из ключа и блока, 40 байт =
	// 5 блоков; T* должен быть кратен 40.
	h, err := NewOMACACPKMMaster(key, MagmaBlockSize, MasterConfig{SectionSize: 16, KeyFrequency: 1280, NewBlock: NewMagma})
	if err != nil {
		t.Fatal(err)
	}
	probes = append(probes, modeProbe{"OMAC-ACPKM-Master", func() { h.Write(piece) },
		h.(*omacMaster).kdf, 5})
	return probes
}

// capacity подаёт режиму секции, пока он не запаникует, и возвращает число
// принятых секций и значение паники.
func capacity(p modeProbe) (n int, pv any) {
	defer func() { pv = recover() }()
	for n = 0; n < 100; n++ {
		p.feed()
	}
	return n, nil
}

func TestMasterModesStopAtMmax(t *testing.T) {
	// Для каждого режима ставим генератор ключей на r секций от предела:
	// режим должен принять ровно на r секций больше, чем уже использовал, а
	// затем запаниковать с ErrMessageTooLong. Режим может уже держать
	// секцию 1 (полученную при создании) или получить её на первом байте,
	// поэтому ёмкость сравнивается между двумя настройками, а не с
	// абсолютным числом.
	var base []int
	for i, p := range masterProbes(t) {
		setKDFRemaining(t, p.kdf, 2*p.blocksPerSection)
		n2, pv2 := capacity(p)
		if pv2 != ErrMessageTooLong {
			t.Errorf("%s: panic %v, want ErrMessageTooLong", p.name, pv2)
		}
		q := masterProbes(t)[i]
		setKDFRemaining(t, q.kdf, 3*q.blocksPerSection)
		n3, pv3 := capacity(q)
		if pv3 != ErrMessageTooLong {
			t.Errorf("%s: panic %v, want ErrMessageTooLong", q.name, pv3)
		}
		if n3 != n2+1 {
			t.Errorf("%s: one more section of key material gives %d -> %d accepted sections, want +1",
				p.name, n2, n3)
		}
		if n2 < 2 || n2 > 3 {
			t.Errorf("%s: %d sections accepted with 2 left in the generator, want 2 or 3", p.name, n2)
		}
		base = append(base, n2)
	}
	t.Logf("sections accepted with two sections of key material left: %v", base)
}

// Генератор паникует с тем же значением при каждом последующем вызове.
func TestMasterModesLimitIsSticky(t *testing.T) {
	for _, p := range masterProbes(t) {
		setKDFRemaining(t, p.kdf, p.blocksPerSection)
		_, pv := capacity(p)
		if pv != ErrMessageTooLong {
			t.Fatalf("%s: first panic %v", p.name, pv)
		}
		func() {
			defer func() {
				if r := recover(); r != ErrMessageTooLong {
					t.Errorf("%s: second panic %v, want ErrMessageTooLong", p.name, r)
				}
			}()
			p.feed()
			t.Errorf("%s: no panic after the limit", p.name)
		}()
	}
}
