package main

import "C"
import "netroute/mobile/engine"

//export NRStart
func NRStart(folder *C.char, index C.int, fd C.int, backup C.int) C.int {
	if engine.Start(C.GoString(folder), int(index), int(fd), int(backup)) != nil {
		return -1
	}
	return 0
}

//export NRStop
func NRStop() { engine.Stop() }

//export NRList
func NRList(path *C.char) *C.char {
	names, err := engine.Names(C.GoString(path))
	if err != nil {
		return nil
	}
	return C.CString(string(names))
}

//export NRProbe
func NRProbe(path *C.char) *C.char {
	data, err := engine.Probe(C.GoString(path))
	if err != nil {
		return nil
	}
	return C.CString(string(data))
}
func main() {}
