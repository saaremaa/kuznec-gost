package kuznec

import (
	"crypto/subtle"
	"errors"
)

// ErrInvalidPadding is returned by UnpadISO7816 when the input does not end
// with a valid ISO/IEC 7816-4 padding.
var ErrInvalidPadding = errors.New("kuznec: invalid padding")

// padSize returns the number of bytes needed to reach a multiple of blockSize.
func padSize(n, blockSize int) int {
	if n%blockSize == 0 {
		return 0
	}
	return blockSize - n%blockSize
}

func checkBlockSize(blockSize int) {
	if blockSize <= 0 {
		panic("kuznec: padding: block size must be positive")
	}
}

// PadZero implements padding procedure 1 of GOST R 34.13-2015: append zero
// bytes until the length is a multiple of blockSize. An input whose length is
// already a multiple of blockSize is returned unchanged.
//
// Zero padding is not reversible on its own: the original length must be
// known to the receiver.
func PadZero(data []byte, blockSize int) []byte {
	checkBlockSize(blockSize)
	n := padSize(len(data), blockSize)
	if n == 0 {
		return data
	}
	out := make([]byte, len(data)+n)
	copy(out, data)
	return out
}

// PadISO7816 implements padding procedure 2 of GOST R 34.13-2015 (also known
// as ISO/IEC 7816-4): append a 0x80 byte and then zero bytes until the length
// is a multiple of blockSize.
func PadISO7816(data []byte, blockSize int) []byte {
	checkBlockSize(blockSize)
	n := padSize(len(data)+1, blockSize)
	out := make([]byte, len(data)+1+n)
	copy(out, data)
	out[len(data)] = 0x80
	return out
}

// PadAuto implements padding procedure 3 of GOST R 34.13-2015: leave data
// unchanged if its length is already a multiple of blockSize, otherwise apply
// PadISO7816.
func PadAuto(data []byte, blockSize int) []byte {
	checkBlockSize(blockSize)
	if len(data)%blockSize == 0 {
		return data
	}
	return PadISO7816(data, blockSize)
}

// UnpadISO7816 removes padding procedure 2. It returns ErrInvalidPadding if
// len(data) is not a positive multiple of blockSize or the last block does not
// contain a valid 0x80 || 0...0 padding.
//
// The last block is examined without data-dependent branches or memory
// accesses, so the running time depends only on len(data) and blockSize, not
// on the padding.  That is not enough on its own to prevent padding-oracle
// attacks: do not reveal why decryption failed, and verify a MAC before
// removing padding.
func UnpadISO7816(data []byte, blockSize int) ([]byte, error) {
	checkBlockSize(blockSize)
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, ErrInvalidPadding
	}
	last := data[len(data)-blockSize:]

	var (
		done    int // 1 once the 0x80 marker has been seen
		invalid int // 1 if a byte other than 0x00 follows the marker position
		idx     int // index of the marker within the last block
	)
	for i := blockSize - 1; i >= 0; i-- {
		is80 := subtle.ConstantTimeByteEq(last[i], 0x80)
		isZero := subtle.ConstantTimeByteEq(last[i], 0x00)
		active := 1 ^ done // still scanning the zero tail
		idx = subtle.ConstantTimeSelect(active&is80, i, idx)
		invalid |= active & (1 ^ (is80 | isZero))
		done |= is80
	}
	if subtle.ConstantTimeEq(int32(done&(1^invalid)), 1) != 1 {
		return nil, ErrInvalidPadding
	}
	return data[:len(data)-blockSize+idx], nil
}
