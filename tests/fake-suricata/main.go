// A stand-in for Suricata on the throwaway Windows machine of tests/windows.ps1: it says it started and then waits to be ended.
package main

import (
	"fmt"
	"os"
	"time"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "-V" {
		fmt.Println("This is Suricata version 8.0.9 RELEASE")
		return
	}
	time.Sleep(time.Second)
	fmt.Println("Notice: threads: Threads created -> W: 1 FM: 1 FR: 1   Engine started.")
	time.Sleep(time.Hour)
}
