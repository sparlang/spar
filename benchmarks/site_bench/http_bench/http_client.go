package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: http_client <port>")
		os.Exit(1)
	}
	url := fmt.Sprintf("http://127.0.0.1:%s/health", os.Args[1])
	client := &http.Client{
		Transport: &http.Transport{
			DisableKeepAlives: true,
		},
	}

	const n = 200
	t0 := time.Now()
	totalBytes := 0
	var h uint64 = 2166136261
	for i := 0; i < n; i++ {
		req, err := http.NewRequest("GET", url, nil)
		if err != nil {
			panic(err)
		}
		req.Close = true
		resp, err := client.Do(req)
		if err != nil {
			panic(err)
		}
		if resp.StatusCode != 200 {
			panic(fmt.Sprintf("status %d", resp.StatusCode))
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			panic(err)
		}
		totalBytes += len(body)
		for _, b := range body {
			h = ((h ^ uint64(b)) * 16777619) & 0x7FFFFFFF
		}
	}
	elapsedUs := time.Since(t0).Microseconds()
	fmt.Printf("TOTAL_BYTES %d\n", totalBytes)
	fmt.Printf("CHECKSUM %d\n", h)
	fmt.Printf("ELAPSED_US %d\n", elapsedUs)
}
