package kuznec

import (
	"fmt"
	"math"
	"math/rand"
	"os"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"testing"
	"time"
)

// Статистический тест на утечки по времени в стиле dudect (Reparaz,
// Balasch, Verbauwhede, "Dude, is my code constant time?", 2017).
//
// Для каждой цели два класса входов подаются в один и тот же код в случайном
// порядке, и фиксируется время выполнения. Если время работы зависит от
// данных, распределения различаются, что t-тест Уэлча показывает как большое
// |t|. Как и в dudect, тест повторяется на измерениях, усечённых по
// нескольким процентилям (крупные выбросы возникают из-за прерываний и
// планирования, а не из-за кода), и берётся наибольшее |t|. dudect считает
// |t| > 10 определённой утечкой, а |t| > 4.5 - подозрительным.
//
// Что означает результат. Успешный прогон показывает, что эта машина в этом
// запуске не смогла различить классы на N выборках; он не доказывает
// постоянство времени выполнения, а отказ на загруженной или
// виртуализированной машине может быть шумом: провалившаяся цель измеряется
// заново на новых выборках и признаётся провалом, только если оба прогона
// превышают порог. Табличные шифры тоже измеряются как положительный
// контроль: там, где они утекают (их таблицы не помещаются в кэш L1), тот же
// стенд должен это показать. Их результаты только логируются и никогда не
// приводят к провалу теста.
//
// Тест медленный и чувствительный к нагрузке, поэтому запускается только по
// запросу:
//
//	KUZNEC_TIMING=1 go test -run TimingLeak -v -timeout 30m
//
// KUZNEC_TIMING_N задаёт число выборок на цель (по умолчанию 100000),
// KUZNEC_TIMING_T - порог отказа для |t| (по умолчанию 10).

type timingTarget struct {
	name string
	// prepare подготавливает вход для класса (0 или 1); время не измеряется.
	prepare func(class int, rng *rand.Rand)
	// op - измеряемая операция.
	op func()
	// control отмечает цель, которая, как ожидается, должна утекать: она только сообщается.
	control bool
}

type timingResult struct {
	t    float64 // наибольшее |t| среди усечений
	crop string  // усечение, давшее его
	n    int
}

func runTiming(tg timingTarget, samples int, seed int64) timingResult {
	rng := rand.New(rand.NewSource(seed))
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	old := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(old)

	// Прогрев кэшей и предсказателя ветвлений.
	for i := 0; i < 200; i++ {
		tg.prepare(i&1, rng)
		tg.op()
	}

	times := [2][]float64{make([]float64, 0, samples/2+1), make([]float64, 0, samples/2+1)}
	for i := 0; i < samples; i++ {
		class := rng.Intn(2)
		tg.prepare(class, rng)
		t0 := time.Now()
		tg.op()
		dt := time.Since(t0)
		times[class] = append(times[class], float64(dt.Nanoseconds()))
	}
	return welchOverCrops(times)
}

// welchOverCrops вычисляет t-тест Уэлча на исходных данных и на данных,
// усечённых по 99-му, 95-му и 90-му процентилям объединённой выборки.
func welchOverCrops(times [2][]float64) timingResult {
	pooled := append(append([]float64(nil), times[0]...), times[1]...)
	sort.Float64s(pooled)
	best := timingResult{n: len(pooled)}
	for _, c := range []struct {
		name string
		q    float64
	}{{"raw", 1}, {"p99", 0.99}, {"p95", 0.95}, {"p90", 0.90}} {
		limit := pooled[int(float64(len(pooled)-1)*c.q)]
		var s [2]struct{ n, mean, m2 float64 } // Уэлфорд
		for cl := 0; cl < 2; cl++ {
			for _, x := range times[cl] {
				if x > limit {
					continue
				}
				s[cl].n++
				d := x - s[cl].mean
				s[cl].mean += d / s[cl].n
				s[cl].m2 += d * (x - s[cl].mean)
			}
		}
		if s[0].n < 2 || s[1].n < 2 {
			continue
		}
		v0, v1 := s[0].m2/(s[0].n-1), s[1].m2/(s[1].n-1)
		den := math.Sqrt(v0/s[0].n + v1/s[1].n)
		if den == 0 {
			continue
		}
		if t := math.Abs((s[0].mean - s[1].mean) / den); t > best.t {
			best.t, best.crop = t, c.name
		}
	}
	return best
}

func timingEnv(name string, def float64) float64 {
	if v := os.Getenv(name); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			return f
		}
	}
	return def
}

// setInput подготавливает входной буфер для класса. Оба класса сначала
// заполняют временный буфер из генератора случайных чисел, и только затем
// класс 0 копирует поверх него фиксированное значение, а класс 1 - свежее
// случайное. Выполнять одинаковую работу для обоих классов важно: если бы
// только случайный класс трогал состояние генератора, он оставлял бы кэши в
// другом состоянии перед измеряемой операцией, и стенд "обнаружил" бы утечку,
// которая на самом деле является его собственным побочным эффектом.
func setInput(class int, rng *rand.Rand, dst, fixed, scratch []byte) {
	rng.Read(scratch)
	if class == 0 {
		copy(dst, fixed)
	} else {
		copy(dst, scratch)
	}
}

// controlSink не даёт компилятору удалить контрольное вычисление.
var controlSink uint64

// timingTargets строит цели. Класс 0 - фиксированный вход, класс 1 - свежий
// случайный, как в dudect.
func timingTargets(t *testing.T) []timingTarget {
	t.Helper()
	key := mustHex("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef")

	var targets []timingTarget

	// Отрицательный контроль: арифметика, вообще не зависящая от входа,
	// примерно той же длительности, что безтабличный блок. Его |t| - уровень
	// шума стенда на этой машине.
	{
		in := make([]byte, 16)
		fixed := make([]byte, 16)
		scratch := make([]byte, 16)
		targets = append(targets, timingTarget{
			name:    "control: data-independent arithmetic",
			prepare: func(class int, rng *rand.Rand) { setInput(class, rng, in, fixed, scratch) },
			op: func() {
				x := uint64(0x9e3779b97f4a7c15)
				for i := 0; i < 3000; i++ {
					x = x*6364136223846793005 + 1442695040888963407
					x ^= x >> 29
				}
				controlSink += x
			},
		})
	}

	// Блочные шифры: открытый текст или шифртекст - секретный вход.
	for _, d := range benchCiphers {
		d := d
		blk, err := d.new(key)
		if err != nil {
			t.Fatal(err)
		}
		n := blk.BlockSize()
		fixed := make([]byte, n)
		for i := range fixed {
			fixed[i] = byte(i * 17)
		}
		in := make([]byte, n)
		out := make([]byte, n)
		scratch := make([]byte, n)
		ct := d.name == "kuznechik-ct" || d.name == "magma-ct"
		for _, dir := range []string{"Encrypt", "Decrypt"} {
			dir := dir
			targets = append(targets, timingTarget{
				name:    d.name + "/" + dir + " (data)",
				control: !ct,
				prepare: func(class int, rng *rand.Rand) { setInput(class, rng, in, fixed, scratch) },
				op: func() {
					if dir == "Encrypt" {
						blk.Encrypt(out, in)
					} else {
						blk.Decrypt(out, in)
					}
				},
			})
		}

		// Разворачивание ключа: ключ - секретный вход. Операция для Magma
		// короткая, поэтому повторяется в одном измерении.
		k := make([]byte, MagmaKeySize)
		fixedKey := append([]byte(nil), key...)
		kscratch := make([]byte, MagmaKeySize)
		reps := 1
		if d.name == "magma" || d.name == "magma-ct" {
			reps = 64
		}
		targets = append(targets, timingTarget{
			name:    d.name + "/key setup (key)",
			control: !ct,
			prepare: func(class int, rng *rand.Rand) { setInput(class, rng, k, fixedKey, kscratch) },
			op: func() {
				for i := 0; i < reps; i++ {
					_, _ = d.new(k)
				}
			},
		})
	}

	// UnpadISO7816: дополнение - секретный вход. Пакет вызовов на измерение
	// поднимает работу выше разрешения таймера. Какие блоки корректны,
	// открыто (функция возвращает ошибку), поэтому сравнения идут внутри
	// одного исхода: корректные блоки с разной длиной дополнения и
	// некорректные блоки с разным содержимым.
	const batch = 256
	blocks := make([][16]byte, batch)
	scratch := make([]byte, 16*batch)
	unpad := func() {
		for i := range blocks {
			_, _ = UnpadISO7816(blocks[i][:], 16)
		}
	}
	targets = append(targets, timingTarget{
		name: "UnpadISO7816 (valid: fixed pad length vs random)",
		prepare: func(class int, rng *rand.Rand) {
			rng.Read(scratch)
			for i := range blocks {
				blocks[i] = [16]byte{}
				pos := 15
				if class == 1 {
					pos = int(scratch[i]) % 16
				}
				blocks[i][pos] = 0x80
			}
		},
		op: unpad,
	})
	targets = append(targets, timingTarget{
		name: "UnpadISO7816 (invalid: fixed content vs random)",
		prepare: func(class int, rng *rand.Rand) {
			rng.Read(scratch)
			for i := range blocks {
				blocks[i] = [16]byte{}
				if class == 1 {
					copy(blocks[i][:], scratch[16*i:16*i+16])
				}
				blocks[i][15] = 0x01 // никогда не корректен: последний байт не 0x00 и не 0x80
			}
		},
		op: unpad,
	})
	return targets
}

func TestTimingLeak(t *testing.T) {
	if os.Getenv("KUZNEC_TIMING") == "" {
		t.Skip("set KUZNEC_TIMING=1 to run the timing leakage test (slow, sensitive to load)")
	}
	samples := int(timingEnv("KUZNEC_TIMING_N", 100000))
	threshold := timingEnv("KUZNEC_TIMING_T", 10)

	for i, tg := range timingTargets(t) {
		tg := tg
		t.Run(tg.name, func(t *testing.T) {
			n := samples
			if tg.control {
				n = samples / 4 // контроли нужно лишь увидеть
			}
			r := runTiming(tg, n, int64(1000+i))
			verdict := "no leakage detected"
			switch {
			case tg.control:
				verdict = "positive control, not enforced"
			case r.t > threshold:
				// Измерить заново на новых выборках, прежде чем назвать это утечкой.
				r2 := runTiming(tg, n, int64(5000+i))
				if r2.t > threshold {
					t.Errorf("timing leak: |t| = %.1f (%s), repeat %.1f (%s), threshold %.1f",
						r.t, r.crop, r2.t, r2.crop, threshold)
					verdict = "LEAK"
				} else {
					verdict = fmt.Sprintf("first run noisy, repeat |t| = %.1f", r2.t)
				}
			case r.t > 4.5:
				verdict = "suspicious (> 4.5), below the threshold"
			}
			t.Logf("%-50s n=%d  max|t| = %6.1f (%s)  %s", tg.name, r.n, r.t, r.crop, verdict)
		})
	}
}

// Сама статистика проверяется без всякого тайминга на синтетических данных:
// одинаковые распределения должны дать малое |t|, а сдвинутое - большое.
func TestWelchOverCrops(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	gen := func(n int, mean float64) []float64 {
		x := make([]float64, n)
		for i := range x {
			x[i] = mean + rng.NormFloat64()*5
		}
		return x
	}

	same := welchOverCrops([2][]float64{gen(20000, 100), gen(20000, 100)})
	if same.t > 5 {
		t.Errorf("identical distributions: |t| = %.1f", same.t)
	}
	// Сдвиг на 0.2 сигмы (1.0 при сигме 5) на 20000 выборках даёт ожидаемое
	// |t| около 20.
	shifted := welchOverCrops([2][]float64{gen(20000, 100), gen(20000, 101)})
	if shifted.t < 10 {
		t.Errorf("a shift of 0.2 sigma over 20000 samples was not detected: |t| = %.1f", shifted.t)
	}

	// Редкие огромные выбросы (прерывания) не должны скрывать реальное различие
	// или создавать ложное: усечения их удаляют.
	a, b := gen(20000, 100), gen(20000, 100)
	for i := 0; i < 20; i++ {
		a[rng.Intn(len(a))] += 1e6
	}
	if r := welchOverCrops([2][]float64{a, b}); r.t > 5 {
		t.Errorf("outliers produced a fake leak: |t| = %.1f (%s)", r.t, r.crop)
	}
}
