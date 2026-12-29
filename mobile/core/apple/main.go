package main

import "C"
import "viaswitch/mobile/engine"

//export VSStart
func VSStart(folder *C.char, index C.int, fd C.int, backup C.int) C.int {
	if engine.Start(C.GoString(folder), int(index), int(fd), int(backup)) != nil {
		return -1
	}
	return 0
}

//export VSStop
func VSStop() { engine.Stop() }

//export VSList
func VSList(path *C.char) *C.char {
	names, err := engine.Names(C.GoString(path))
	if err != nil {
		return nil
	}
	return C.CString(string(names))
}

//export VSProbe
func VSProbe(path *C.char) *C.char {
	data, err := engine.Probe(C.GoString(path))
	if err != nil {
		return nil
	}
	return C.CString(string(data))
}
func main() {}
