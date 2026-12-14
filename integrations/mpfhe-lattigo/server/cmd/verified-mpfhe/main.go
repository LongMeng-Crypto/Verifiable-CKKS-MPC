package main

import (
	"flag"
	"fmt"
	"os"

	"mpfhe/verified"
)

// main parses the options for parameter preflight and the two-party benchmark.
func main() {
	var opt verified.Options
	flag.StringVar(&opt.ServerConfig, "server-config", "", "optional JSON server configuration preserving client parameters")
	flag.StringVar(&opt.RustBin, "rust-bin", "", "path to mpfhe-zk")
	flag.StringVar(&opt.Output, "out", "", "fresh output directory")
	flag.StringVar(&opt.Profile, "profile", "b8", "b8 or b16")
	flag.IntVar(&opt.Repetitions, "repetitions", 10, "measured proofs per relation")
	flag.IntVar(&opt.Warmup, "warmup", 1, "unmeasured warmups per relation")
	flag.IntVar(&opt.ServerLogN, "server-log-n", 0, "select server preset 13 or 16")
	flag.IntVar(&opt.Requests, "requests", 0, "whole online request samples per key setup")
	flag.IntVar(&opt.RequestWarmup, "request-warmup", 0, "whole online request warmups per key setup")
	flag.BoolVar(&opt.Preflight, "preflight", false, "derive server parameters without generating keys")
	flag.Parse()
	if (!opt.Preflight && opt.RustBin == "") || opt.Output == "" {
		fmt.Fprintln(os.Stderr, "--rust-bin and --out are required")
		os.Exit(2)
	}
	if _, err := verified.Run(opt); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
