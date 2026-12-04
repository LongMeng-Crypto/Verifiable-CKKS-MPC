package main

import (
	"flag"
	"fmt"
	"mpfhe/verified"
	"os"
)

// main runs the isolated six-proof two-party integration benchmark.
func main() {
	var opt verified.Options
	flag.StringVar(&opt.ServerConfig, "server-config", "", "optional JSON server configuration preserving client parameters")
	flag.StringVar(&opt.RustBin, "rust-bin", "", "path to mpfhe-zk")
	flag.StringVar(&opt.Output, "out", "", "fresh output directory")
	flag.StringVar(&opt.Profile, "profile", "b8", "b8 or b16")
	flag.IntVar(&opt.Repetitions, "repetitions", 10, "measured proofs per relation")
	flag.IntVar(&opt.Warmup, "warmup", 1, "unmeasured warmups per relation")
	flag.Parse()
	if opt.RustBin == "" || opt.Output == "" {
		fmt.Fprintln(os.Stderr, "--rust-bin and --out are required")
		os.Exit(2)
	}
	if _, err := verified.Run(opt); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
