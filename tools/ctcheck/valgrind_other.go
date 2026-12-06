//go:build !amd64

package main

func markSecret(b []byte) { panic("ctcheck needs amd64 and Valgrind") }
func markPublic(b []byte) {}
