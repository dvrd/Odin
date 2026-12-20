package test_core_compress

import "core:bytes"
import "core:compress"
import "core:compress/zstd"
import "core:io"
import "core:mem"
import "core:testing"

@(test)
zstd_writer_identity :: proc(t: ^testing.T) {
	page := zstd_tsv_page()
	defer delete(page)
	for level in 1..=9 {
		packed, expected: [dynamic]u8
		defer delete(packed)
		defer delete(expected)
		aw := Append_Writer{&packed, -1}
		dict := ZSTD_TRAINED if level % 2 == 0 else ZSTD_RAW
		w: zstd.Writer
		err := zstd.writer_init(&w, append_writer(&aw), zstd.Level(level), dictionary = dict)
		testing.expect_value(t, err, nil)
		defer zstd.writer_destroy(&w)
		for input in ([][]u8{nil, ZSTD_SAMPLE, page[:131072], page}) {
			testing.expect_value(t, zstd.compress(&expected, input, zstd.Level(level), dictionary = dict), nil)
			for pattern in Write_Pattern {
				if (pattern == .Bytes && len(input) > 1024) || (SLIM_TESTS && pattern != .Edges) {
					continue
				}
				clear(&packed)
				testing.expect_value(t, zstd.writer_reset(&w, append_writer(&aw), i64(len(input))), nil)
				rest := input
				for len(rest) > 0 {
					k := min(codec_pattern_sizes(pattern, len(rest)), len(rest))
					n, write_err := zstd.writer_write(&w, rest[:k])
					testing.expect_value(t, write_err, nil)
					testing.expect_value(t, n, k)
					rest = rest[k:]
				}
				testing.expect_value(t, zstd.writer_finish(&w), nil)
				testing.expect_value(t, zstd.writer_finish(&w), nil)
				testing.expectf(t, bytes.equal(expected[:], packed[:]), "Level %d, %v, %d bytes", level, pattern, len(input))
				_, closed := zstd.writer_write(&w, nil)
				testing.expect_value(t, closed, io.Error.Closed)
			}
		}
	}
}

@(test)
zstd_writer_stream :: proc(t: ^testing.T) {
	page := zstd_tsv_page()
	defer delete(page)
	packed, expected, out: [dynamic]u8
	defer delete(packed)
	defer delete(expected)
	defer delete(out)
	aw := Append_Writer{&packed, -1}
	buf := make([]u8, zstd.writer_buffer_size(.Fastest))
	defer delete(buf)
	w: zstd.Writer
	testing.expect_value(t, zstd.writer_init(&w, append_writer(&aw), .Fastest, options = {buffer = buf}), nil)
	stream := zstd.writer_to_stream(&w)
	defer io.destroy(stream)
	testing.expect_value(t, zstd.writer_flush(&w), nil)
	testing.expect_value(t, io.flush(stream), nil)
	for _ in 0..<5 {
		append(&expected, ..page)
		n, err := io.write(stream, page)
		testing.expect_value(t, n, len(page))
		testing.expect_value(t, err, nil)
		testing.expect_value(t, io.flush(stream), nil)
		testing.expect(t, len(packed) > 0)
	}
	testing.expect_value(t, io.close(stream), nil)
	testing.expect_value(t, zstd.writer_flush(&w), io.Error.Closed)
	testing.expect_value(t, io.flush(stream), io.Error.Closed)
	testing.expect_value(t, zstd.writer_finish(&w), nil)
	testing.expect_value(t, packed[4] & 0xe0, 0)
	testing.expect_value(t, zstd.decompress(&out, packed[:]), nil)
	testing.expect(t, bytes.equal(out[:], expected[:]))
}

@(test)
zstd_writer_errors :: proc(t: ^testing.T) {
	packed: [dynamic]u8
	defer delete(packed)
	aw := Append_Writer{&packed, 5}
	dst := append_writer(&aw)
	w: zstd.Writer
	defer zstd.writer_destroy(&w)
	GE :: compress.General_Error
	testing.expect_value(t, zstd.writer_init(&w, dst, input_size = -2), GE.Incompatible_Options)
	testing.expect_value(t, zstd.writer_init(&w, dst, options = {buffer = []byte{1}}), GE.Incompatible_Options)
	testing.expect_value(t, zstd.writer_init(&w, dst, options = {max_memory = 1}), GE.Memory_Limit_Exceeded)
	testing.expect_value(t, zstd.writer_flush(&w), GE.Memory_Limit_Exceeded)
	testing.expect_value(t, io.flush(zstd.writer_to_stream(&w)), io.Error.Unknown)
	testing.expect_value(t, zstd.writer_init(&w, dst, input_size = 3), nil)
	n, err := zstd.writer_write(&w, ZSTD_SAMPLE)
	testing.expect_value(t, n, 0)
	testing.expect_value(t, err, GE.Size_Mismatch)
	testing.expect_value(t, zstd.writer_finish(&w), GE.Size_Mismatch)
	testing.expect_value(t, zstd.writer_reset(&w, dst, 4), nil)
	testing.expect_value(t, zstd.writer_finish(&w), GE.Size_Mismatch)
	testing.expect_value(t, zstd.writer_reset(&w, dst), nil)
	_, err = zstd.writer_write(&w, ZSTD_SAMPLE)
	testing.expect_value(t, err, nil)
	testing.expect_value(t, zstd.writer_flush(&w), io.Error.Short_Write)
	testing.expect_value(t, io.flush(zstd.writer_to_stream(&w)), io.Error.Short_Write)
	testing.expect_value(t, zstd.writer_finish(&w), io.Error.Short_Write)
	aw.fail_at = -1
	testing.expect_value(t, zstd.writer_reset(&w, dst, 0), nil)
	testing.expect_value(t, zstd.writer_finish(&w), nil)
	zstd.writer_destroy(&w)
	testing.expect_value(t, zstd.writer_reset(&w, dst), GE.Incompatible_Options)
}

@(test)
zstd_writer_memory :: proc(t: ^testing.T) {
	for number in 1..=9 {
		level := zstd.Level(number)
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, context.allocator)
		defer mem.tracking_allocator_destroy(&track)
		w: zstd.Writer
		err := zstd.writer_init(&w, {}, level, allocator = mem.tracking_allocator(&track))
		testing.expect_value(t, err, nil)
		zstd.writer_destroy(&w)
		peak := int(track.peak_memory_allocated)
		testing.expect_value(t, len(track.allocation_map), 0)
		testing.expect_value(t, zstd.writer_init(&w, {}, level, options = {max_memory = peak - 1}), compress.General_Error.Memory_Limit_Exceeded)
		testing.expect_value(t, zstd.writer_init(&w, {}, level, options = {max_memory = peak}), nil)
		zstd.writer_destroy(&w)
	}
}

@(test)
zstd_writer_wrap :: proc(t: ^testing.T) {
	// The period doesn't divide the window or block size, so matches
	// span both pieces of history. Repeat with an unaligned flush.
	size := zstd.writer_buffer_size(.Fastest)
	input := make([]u8, 2 * size + 37)
	defer delete(input)
	period := ZSTD_SAMPLE
	for &b, i in input {
		b = period[i % len(period)]
	}
	packed, expected, out: [dynamic]u8
	defer delete(packed)
	defer delete(expected)
	defer delete(out)
	aw := Append_Writer{&packed, -1}
	dst := append_writer(&aw)
	w: zstd.Writer
	defer zstd.writer_destroy(&w)
	testing.expect_value(t, zstd.writer_init(&w, dst, .Fastest, dictionary = ZSTD_TRAINED), nil)
	for split in ([]int{0, 37, 0}) {
		clear(&packed)
		testing.expect_value(t, zstd.writer_reset(&w, dst, i64(len(input))), nil)
		n, err := zstd.writer_write(&w, input[:split])
		testing.expect_value(t, n, split)
		testing.expect_value(t, err, nil)
		testing.expect_value(t, zstd.writer_flush(&w), nil)
		n, err = zstd.writer_write(&w, input[split:])
		testing.expect_value(t, n, len(input) - split)
		testing.expect_value(t, err, nil)
		testing.expect_value(t, zstd.writer_finish(&w), nil)
		if split == 0 {
			testing.expect_value(t, zstd.compress(&expected, input, .Fastest, dictionary = ZSTD_TRAINED), nil)
			testing.expect(t, bytes.equal(packed[:], expected[:]))
		}
		testing.expect_value(t, zstd.decompress(&out, packed[:], dictionary = ZSTD_TRAINED), nil)
		testing.expect(t, bytes.equal(input, out[:]))
	}
}

// Run with -define:ZSTD_NORMALIZE_AT=16777216 to rebase match positions
// while the writer still has a full window of usable history.
@(test)
zstd_normalize :: proc(t: ^testing.T) {
	seed := Lz4_Test_Lcg{state = 0x8878}
	input := lz4_test_lcg_bytes(&seed, zstd.BLOCK_SIZE_MAX)
	defer delete(input)
	packed: [dynamic]byte
	defer delete(packed)
	aw := Append_Writer{&packed, -1}
	w: zstd.Writer
	defer zstd.writer_destroy(&w)
	testing.expect_value(t, zstd.writer_init(&w, append_writer(&aw), .Default), nil)
	blocks := 18 * 8
	for _ in 0..<blocks {
		n, err := zstd.writer_write(&w, input)
		testing.expect_value(t, n, len(input))
		testing.expect_value(t, err, nil)
	}
	testing.expect_value(t, zstd.writer_finish(&w), nil)
	testing.expect(t, len(packed) < 2 * len(input))
	data := packed[:]
	ctx := compress.init_context(&data)
	r: zstd.Reader
	defer zstd.reader_destroy(&r)
	testing.expect_value(t, zstd.reader_init(&r, &ctx), nil)
	block := make([]u8, len(input))
	defer delete(block)
	for _ in 0..<blocks {
		n, err := zstd.reader_read(&r, block)
		testing.expect_value(t, err, nil)
		testing.expect(t, bytes.equal(block[:n], input))
	}
	_, err := zstd.reader_read(&r, block)
	testing.expect_value(t, err, io.Error.EOF)
}
