package main

import (
	"fmt"
	"strconv"
	"time"
)

func main() {
	t0 := time.Now()
	var acc int64
	for i := 0; i < 50000; i++ {
		buf := make([]byte, 0, 4096)
		hist := make([]int64, 512)
		var h uint64 = 2166136261
		for k := 0; k < 128; k++ {
			v := uint64((i + (k * 13)) & 255)
			buf = append(buf, byte(v))
			h = ((h ^ v) * 16777619) & 0x7FFFFFFF
			slot := int(v & 511)
			hist[slot]++
		}
		reqID := "req-" + strconv.Itoa(i)
		_ = buf[0]
		acc = (acc + int64(h&65535) + hist[i&255] + int64(len(reqID))) & 0x7FFFFFFF
	}
	elapsedUs := time.Since(t0).Microseconds()
	fmt.Printf("CHECKSUM %d\n", acc)
	fmt.Printf("ELAPSED_US %d\n", elapsedUs)
}
