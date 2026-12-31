package main

import (
	"encoding/json"
	"fmt"
	"time"
)

type TelemetryDoc struct {
	ID           int64  `json:"id"`
	Service      string `json:"service"`
	LatencyUs    int64  `json:"latency_us"`
	Status       int64  `json:"status"`
	Ok           bool   `json:"ok"`
	PayloadBytes int64  `json:"payload_bytes"`
}

func main() {
	const n = 5000
	docs := make([][]byte, n)
	inBytes := 0
	for i := 0; i < n; i++ {
		lat := ((i * 73) + 19) % 400
		st := 200
		if (i % 19) == 0 {
			st = 503
		}
		if (i % 37) == 0 {
			st = 429
		}
		ok := st == 200
		plen := 64 + ((i * 11) % 4096)
		b := []byte(fmt.Sprintf(
			`{"id":%d,"service":"svc-%d","latency_us":%d,"status":%d,"ok":%t,"payload_bytes":%d}`,
			i, i%16, lat, st, ok, plen))
		inBytes += len(b)
		docs[i] = b
	}

	t0 := time.Now()
	var acc int64
	for i := 0; i < n; i++ {
		var d TelemetryDoc
		if err := json.Unmarshal(docs[i], &d); err != nil {
			panic(err)
		}
		var okBit int64
		if d.Ok {
			okBit = 1
		}
		v := (d.ID + d.LatencyUs*3 + d.Status*7 + okBit*13 + int64(len(d.Service))*17 + d.PayloadBytes*5) & 0x7FFFFFFF
		acc = (acc + v) & 0x7FFFFFFF
	}
	elapsedUs := time.Since(t0).Microseconds()
	fmt.Printf("INPUT_BYTES %d\n", inBytes)
	fmt.Printf("CHECKSUM %d\n", acc)
	fmt.Printf("ELAPSED_US %d\n", elapsedUs)
}
