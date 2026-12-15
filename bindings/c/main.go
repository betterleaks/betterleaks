//go:build cgo && betterleaks_ffi

// Build explicitly with -tags betterleaks_ffi -buildmode=c-archive. Keeping this
// opt-in preserves the CLI's CGO_ENABLED=0 build and normal Go package graph.
package main

/*
#include "betterleaks.h"
#include <stdlib.h>
#if defined(__linux__) && defined(BL_LIBC_GNU)
#include <features.h>
#if !defined(__GLIBC__)
#error "The GNU target requires a glibc compiler/sysroot"
#endif
#endif
*/
import "C"

import (
	"bytes"
	"errors"
	"unsafe"
)

func copyInput(data *C.uint8_t, length C.size_t, limit int) ([]byte, error) {
	if uint64(length) > uint64(limit) {
		return nil, failure(statusLimit, "input buffer exceeds its size limit")
	}
	if length == 0 {
		return nil, nil
	}
	if data == nil {
		return nil, failure(statusInvalid, "non-empty input has a null pointer")
	}
	// All limits fit C.int. Copy before starting any Go workers so the caller's
	// buffer cannot be retained by Go after this native call returns.
	return C.GoBytes(unsafe.Pointer(data), C.int(length)), nil
}

func outputBuffer(data []byte) C.bl_buffer {
	if len(data) == 0 {
		return C.bl_buffer{}
	}
	return C.bl_buffer{data: (*C.uint8_t)(C.CBytes(data)), len: C.size_t(len(data))}
}

func writeError(out *C.bl_buffer, err error) C.int32_t {
	*out = outputBuffer([]byte(err.Error()))
	var api *apiError
	if errors.As(err, &api) {
		return C.int32_t(api.status)
	}
	return C.BL_INTERNAL_ERROR
}

// Recover only panics in the calling goroutine. Fatal runtime failures and
// panics in engine workers are not isolated from the embedding application.
func recoverCall(status *C.int32_t, outError *C.bl_buffer) {
	if recover() != nil {
		*status = writeError(outError, failure(statusInternal, "internal panic in native bridge"))
	}
}

//export bl_abi_version
func bl_abi_version() C.uint32_t { return abiVersion }

//export bl_max_input_bytes
func bl_max_input_bytes(handle C.uint64_t) C.size_t {
	handles.RLock()
	defer handles.RUnlock()
	if s := scanners[uint64(handle)]; s != nil {
		return C.size_t(s.inputLimit())
	}
	if r := redactors[uint64(handle)]; r != nil {
		return C.size_t(r.inputLimit())
	}
	return 0
}

//export bl_scanner_new
func bl_scanner_new(options *C.uint8_t, optionsLen C.size_t, outScanner *C.uint64_t, outError *C.bl_buffer) (status C.int32_t) {
	return createHandle(options, optionsLen, outScanner, outError, newScanner, scanners)
}

//export bl_redactor_new
func bl_redactor_new(options *C.uint8_t, optionsLen C.size_t, outHandle *C.uint64_t, outError *C.bl_buffer) C.int32_t {
	return createHandle(options, optionsLen, outHandle, outError, newRedactor, redactors)
}

func createHandle[T any](options *C.uint8_t, optionsLen C.size_t, outScanner *C.uint64_t, outError *C.bl_buffer, create func([]byte) (T, error), registry registry[T]) (status C.int32_t) {
	if outScanner == nil || outError == nil {
		return C.BL_INVALID_ARGUMENT
	}
	*outScanner, *outError = 0, C.bl_buffer{}
	defer recoverCall(&status, outError)
	data, err := copyInput(options, optionsLen, maxOptionsBytes)
	if err != nil {
		return writeError(outError, err)
	}
	scanner, err := create(data)
	if err != nil {
		return writeError(outError, err)
	}
	handle, err := registry.add(scanner)
	if err != nil {
		return writeError(outError, err)
	}
	*outScanner = C.uint64_t(handle)
	return C.BL_OK
}

//export bl_scanner_scan
func bl_scanner_scan(handle C.uint64_t, input *C.uint8_t, inputLen C.size_t,
	attributes *C.uint8_t, attributesLen C.size_t, outResult, outError *C.bl_buffer) (status C.int32_t) {
	return runText(handle, input, inputLen, attributes, attributesLen, outResult, outError, scanners, (*nativeScanner).process)
}

//export bl_scanner_spans
func bl_scanner_spans(handle C.uint64_t, input *C.uint8_t, inputLen C.size_t,
	attributes *C.uint8_t, attributesLen C.size_t, outResult, outError *C.bl_buffer) C.int32_t {
	return runText(handle, input, inputLen, attributes, attributesLen, outResult, outError, scanners, (*nativeScanner).spans)
}

//export bl_redactor_redact
func bl_redactor_redact(handle C.uint64_t, input *C.uint8_t, inputLen C.size_t,
	attributes *C.uint8_t, attributesLen C.size_t, outResult, outError *C.bl_buffer) C.int32_t {
	return runText(handle, input, inputLen, attributes, attributesLen, outResult, outError, redactors, (*nativeRedactor).process)
}

type textEngine interface {
	inputLimit() int
}

func runText[T textEngine](handle C.uint64_t, input *C.uint8_t, inputLen C.size_t,
	attributes *C.uint8_t, attributesLen C.size_t, outResult, outError *C.bl_buffer, registry registry[T], process func(T, []byte, []byte) ([]byte, error)) (status C.int32_t) {
	if outResult == nil || outError == nil || outResult == outError {
		return C.BL_INVALID_ARGUMENT
	}
	*outResult, *outError = C.bl_buffer{}, C.bl_buffer{}
	defer recoverCall(&status, outError)
	scanner, err := registry.get(uint64(handle))
	if err != nil {
		return writeError(outError, err)
	}
	data, err := copyInput(input, inputLen, scanner.inputLimit())
	if err != nil {
		return writeError(outError, err)
	}
	attrs, err := copyInput(attributes, attributesLen, maxAttributeBytes)
	if err != nil {
		return writeError(outError, err)
	}
	encoded, err := process(scanner, data, attrs)
	if err != nil {
		return writeError(outError, err)
	}
	*outResult = outputBuffer(encoded)
	return C.BL_OK
}

//export bl_scanner_scan_file
func bl_scanner_scan_file(handle C.uint64_t, path *C.uint8_t, pathLen C.size_t,
	outResult, outError *C.bl_buffer) (status C.int32_t) {
	if outResult == nil || outError == nil || outResult == outError {
		return C.BL_INVALID_ARGUMENT
	}
	*outResult, *outError = C.bl_buffer{}, C.bl_buffer{}
	defer recoverCall(&status, outError)
	scanner, err := scanners.get(uint64(handle))
	if err != nil {
		return writeError(outError, err)
	}
	name, err := copyInput(path, pathLen, maxAttributeBytes)
	if err != nil {
		return writeError(outError, err)
	}
	if len(name) == 0 || bytes.IndexByte(name, 0) >= 0 {
		return writeError(outError, failure(statusInvalid, "expected a nonempty path without NUL"))
	}
	encoded, err := scanner.scanFile(string(name))
	if err != nil {
		return writeError(outError, err)
	}
	*outResult = outputBuffer(encoded)
	return C.BL_OK
}

//export bl_scanner_start
func bl_scanner_start(handle C.uint64_t, input *C.uint8_t, inputLen C.size_t, options *C.uint8_t, optionsLen C.size_t, outCursor *C.uint64_t, outError *C.bl_buffer) (status C.int32_t) {
	if outCursor == nil || outError == nil {
		return C.BL_INVALID_ARGUMENT
	}
	*outCursor, *outError = 0, C.bl_buffer{}
	defer recoverCall(&status, outError)
	scanner, err := scanners.get(uint64(handle))
	if err != nil {
		return writeError(outError, err)
	}
	raw, err := copyInput(options, optionsLen, maxAttributeBytes)
	if err != nil {
		return writeError(outError, err)
	}
	opts, err := parseSourceOptions(raw)
	if err != nil {
		return writeError(outError, err)
	}
	data, err := copyInput(input, inputLen, opts.inputLimit(scanner))
	if err != nil {
		return writeError(outError, err)
	}
	cursor, err := scanner.start(data, opts)
	if err != nil {
		return writeError(outError, err)
	}
	id, err := cursors.add(cursor)
	if err != nil {
		cursor.cancel()
		return writeError(outError, err)
	}
	*outCursor = C.uint64_t(id)
	return C.BL_OK
}

//export bl_scan_next
func bl_scan_next(handle C.uint64_t, outResult, outError *C.bl_buffer) (status C.int32_t) {
	if outResult == nil || outError == nil || outResult == outError {
		return C.BL_INVALID_ARGUMENT
	}
	*outResult, *outError = C.bl_buffer{}, C.bl_buffer{}
	defer recoverCall(&status, outError)
	cursor, err := cursors.get(uint64(handle))
	if err != nil {
		return writeError(outError, err)
	}
	data, err := cursor.next()
	if err != nil {
		return writeError(outError, err)
	}
	*outResult = outputBuffer(data)
	return C.BL_OK
}

//export bl_scan_cancel
func bl_scan_cancel(handle C.uint64_t) C.int32_t {
	cursor, err := cursors.get(uint64(handle))
	if err != nil {
		return C.BL_INVALID_ARGUMENT
	}
	cursor.cancel()
	return C.BL_OK
}

//export bl_scan_free
func bl_scan_free(handle C.uint64_t) C.int32_t {
	cursor := cursors.remove(uint64(handle))
	if cursor == nil {
		return C.BL_INVALID_ARGUMENT
	}
	cursor.cancel()
	return C.BL_OK
}

//export bl_scanner_free
func bl_scanner_free(handle C.uint64_t) C.int32_t {
	if scanners.remove(uint64(handle)) == nil {
		return C.BL_INVALID_ARGUMENT
	}
	return C.BL_OK
}

//export bl_redactor_free
func bl_redactor_free(handle C.uint64_t) C.int32_t {
	if redactors.remove(uint64(handle)) == nil {
		return C.BL_INVALID_ARGUMENT
	}
	return C.BL_OK
}

//export bl_buffer_free
func bl_buffer_free(buffer C.bl_buffer) { C.free(unsafe.Pointer(buffer.data)) }

func main() {}
