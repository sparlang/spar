package main

import (
	"fmt"
	"runtime"
	"sync"
	"time"
)

type TelemetryEvent struct {
	id           int64
	latencyUs    int64
	status       int64
	payloadBytes int64
}

func modPowItem(x int64) int64 {
	base := (x % 65521) + 3
	exp := int64(65537)
	res := int64(1)
	for k := 0; k < 17; k++ {
		if (exp & 1) == 1 {
			res = (res * base) % 65521
		}
		base = (base * base) % 65521
		exp >>= 1
	}
	return res
}

func stage1Sieve(limit int) int64 {
	flags := make([]byte, limit+1)
	for i := 2; i*i <= limit; i++ {
		if flags[i] == 0 {
			for j := i * i; j <= limit; j += i {
				flags[j] = 1
			}
		}
	}
	var count int64
	prev := 0
	var gapHash uint64 = 17
	for p := 2; p <= limit; p++ {
		if flags[p] == 0 {
			count++
			if prev > 0 {
				gap := uint64(p - prev)
				gapHash = ((gapHash * 31) + gap) & 0x7FFFFFFFFFFFFFFF
			}
			prev = p
		}
	}
	return (count * 1000000) + int64(gapHash%1000000)
}

func stage2ParallelCrypto(n int) int64 {
	xs := make([]int64, n)
	out := make([]int64, n)
	for i := 0; i < n; i++ {
		xs[i] = int64(i + 1)
	}
	workers := runtime.NumCPU()
	chunk := (n + workers - 1) / workers
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		start := w * chunk
		if start >= n {
			break
		}
		end := start + chunk
		if end > n {
			end = n
		}
		wg.Add(1)
		go func(s, e int) {
			defer wg.Done()
			for i := s; i < e; i++ {
				out[i] = modPowItem(xs[i])
			}
		}(start, end)
	}
	wg.Wait()
	var total int64
	for i := 0; i < n; i++ {
		total += out[i]
	}
	return total
}

func stage3Matmul(dim int, rounds int) int64 {
	elems := dim * dim
	a := make([]float64, elems)
	b := make([]float64, elems)
	c := make([]float64, elems)
	for i := 0; i < dim; i++ {
		for j := 0; j < dim; j++ {
			a[i*dim+j] = float64((i*131+j*17)%97) * 0.01
			b[i*dim+j] = float64((i*37+j*101)%89) * 0.01
		}
	}
	workers := runtime.NumCPU()
	rowsPer := (dim + workers - 1) / workers
	diagSum := 0.0
	for r := 0; r < rounds; r++ {
		clear(c)
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			rStart := w * rowsPer
			if rStart >= dim {
				break
			}
			rEnd := rStart + rowsPer
			if rEnd > dim {
				rEnd = dim
			}
			wg.Add(1)
			go func(rs, re int) {
				defer wg.Done()
				for i := rs; i < re; i++ {
					ci := i * dim
					for k := 0; k < dim; k++ {
						aik := a[ci+k]
						bk := k * dim
						for j := 0; j < dim; j++ {
							c[ci+j] += aik * b[bk+j]
						}
					}
				}
			}(rStart, rEnd)
		}
		wg.Wait()
		for i := 0; i < dim; i++ {
			diagSum += c[i*dim+i]
		}
	}
	return int64(diagSum * 1000.0)
}

func fnvMix(h uint64, v int64) uint64 {
	x := (h ^ uint64(v)) & 0x7FFFFFFFFFFFFFFF
	return (x * 1099511628211) & 0x7FFFFFFFFFFFFFFF
}

func stage4Telemetry(n int64) int64 {
	var h uint64 = 1469598103934665603
	var anomalies int64
	var maxLat int64
	for i := int64(0); i < n; i++ {
		lat := ((i * 73) + 19) % 400
		st := int64(200)
		if (i % 19) == 0 {
			st = 503
		}
		if (i % 37) == 0 {
			st = 429
		}
		plen := 64 + ((i * 11) % 4096)
		ev := TelemetryEvent{id: i, latencyUs: lat, status: st, payloadBytes: plen}
		if ev.latencyUs > 250 || ev.status >= 500 {
			anomalies++
		}
		if ev.latencyUs > maxLat {
			maxLat = ev.latencyUs
		}
		h = fnvMix(h, ev.id)
		h = fnvMix(h, ev.latencyUs)
		h = fnvMix(h, ev.status)
		h = fnvMix(h, ev.payloadBytes)
	}
	return ((anomalies * 10000) + maxLat) ^ int64(h&0xFFFFFFFF)
}

func main() {
	t0 := time.Now()
	c1 := stage1Sieve(2000000)
	t1 := time.Now()
	c2 := stage2ParallelCrypto(500000)
	t2 := time.Now()
	c3 := stage3Matmul(256, 3)
	t3 := time.Now()
	c4 := stage4Telemetry(100000)
	t4 := time.Now()

	fmt.Printf("CHECKSUMS %d %d %d %d\n", c1, c2, c3, c4)
	fmt.Printf("TIMINGS_US %d %d %d %d %d\n",
		t1.Sub(t0).Microseconds(),
		t2.Sub(t1).Microseconds(),
		t3.Sub(t2).Microseconds(),
		t4.Sub(t3).Microseconds(),
		t4.Sub(t0).Microseconds())
}
