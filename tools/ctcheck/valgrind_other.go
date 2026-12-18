//go:build !amd64 && !arm64

package main

func markSecret(b []byte) { panic("ctcheck нужны amd64 или arm64 и Valgrind") }
func markPublic(b []byte) {}
