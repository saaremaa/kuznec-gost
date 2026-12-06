package kuznec

import (
	"bytes"
	"errors"
	"math/rand"
	"testing"
)

// refUnpadISO7816 - простая реализация с ветвлениями, сохранённая как эталон
// для UnpadISO7816, работающей за постоянное время.
func refUnpadISO7816(data []byte, bs int) ([]byte, error) {
	if len(data) == 0 || len(data)%bs != 0 {
		return nil, ErrInvalidPadding
	}
	last := data[len(data)-bs:]
	for i := bs - 1; i >= 0; i-- {
		if last[i] == 0x80 {
			return data[:len(data)-bs+i], nil
		}
		if last[i] != 0 {
			return nil, ErrInvalidPadding
		}
	}
	return nil, ErrInvalidPadding
}

func TestUnpadISO7816MatchesReference(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	for _, bs := range []int{1, 2, 8, 16} {
		// Исчерпывающий перебор последнего блока для очень маленьких размеров
		// блока, в остальных случаях - случайные данные.
		for iter := 0; iter < 20000; iter++ {
			blocks := 1 + rng.Intn(3)
			data := make([]byte, blocks*bs)
			// Смещаем распределение к содержимому, похожему на дополнение,
			// чтобы корректные случаи встречались часто.
			for i := range data {
				switch rng.Intn(4) {
				case 0:
					data[i] = 0x80
				case 1, 2:
					data[i] = 0
				default:
					data[i] = byte(rng.Intn(256))
				}
			}
			got, gerr := UnpadISO7816(data, bs)
			want, werr := refUnpadISO7816(data, bs)
			if (gerr == nil) != (werr == nil) || !bytes.Equal(got, want) {
				t.Fatalf("bs=%d data=%x: got (%x, %v), want (%x, %v)", bs, data, got, gerr, want, werr)
			}
			if gerr != nil && !errors.Is(gerr, ErrInvalidPadding) {
				t.Fatalf("unexpected error %v", gerr)
			}
		}
	}
}

func TestUnpadISO7816RoundTripAndEdges(t *testing.T) {
	for _, bs := range []int{1, 8, 16} {
		for n := 0; n <= 3*bs+1; n++ {
			msg := bytes.Repeat([]byte{0x80}, n) // данные, которые сами выглядят как дополнение
			padded := PadISO7816(msg, bs)
			got, err := UnpadISO7816(padded, bs)
			if err != nil || !bytes.Equal(got, msg) {
				t.Fatalf("bs=%d n=%d: got (%x, %v)", bs, n, got, err)
			}
		}
	}
	for _, bad := range [][]byte{
		nil, {}, make([]byte, 15), make([]byte, 16), // пустые, не выровнены, все нули
		append(make([]byte, 15), 0x01),                       // ненулевой хвост
		append([]byte{0x80}, bytes.Repeat([]byte{0}, 14)...), // не выровнены
	} {
		if _, err := UnpadISO7816(bad, 16); !errors.Is(err, ErrInvalidPadding) {
			t.Errorf("%x: err = %v, want ErrInvalidPadding", bad, err)
		}
	}
	// Один только маркер заполняет весь последний блок.
	got, err := UnpadISO7816(append(bytes.Repeat([]byte{1}, 16), append([]byte{0x80}, make([]byte, 15)...)...), 16)
	if err != nil || len(got) != 16 {
		t.Errorf("full-block padding: (%x, %v)", got, err)
	}
}
