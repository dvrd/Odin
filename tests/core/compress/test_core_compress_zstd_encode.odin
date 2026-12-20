package test_core_compress

import "core:bytes"
import "core:compress"
import "core:compress/zstd"
import "core:mem"
import "core:slice"
import "core:testing"

@(test)
zstd_compress_frames :: proc(t: ^testing.T) {
	s := new(zstd.ZSTD)
	defer free(s)
	packed: [dynamic]u8
	defer delete(packed)
	input := make([]u8, 131073)
	defer delete(input)
	guard := make([]u8, zstd.compress_bound(len(input)) + 2)
	defer delete(guard)
	out := make([]u8, len(input))
	defer delete(out)
	for &b, i in input {
		b = u8(i * 13)
	}
	for size in ([]int{0, 1, 2, 3, 4, 7, 8, 31, 32, 63, 64, 127, 128, 255, 256, 1023, 1024,
	                   65535, 65536, 65791, 65792, 131071, 131072, 131073}) {
		for flags in ([]zstd.Frame_Flags{{}, {.Content_Size}, {.Content_Checksum}, zstd.DEFAULT_FRAME_FLAGS}) {
			opts := zstd.Frame_Options{flags = flags}
			src := input[:size]
			testing.expect_value(t, zstd.compress(&packed, src, frame_options = opts), nil)
			n := len(packed)
			testing.expect(t, n <= zstd.compress_bound(size, opts))
			guard[0], guard[n + 1] = 34, 56
			written, err := zstd.compress(s, guard[1:][:n], src, frame_options = opts)
			testing.expect_value(t, err, nil)
			testing.expect_value(t, written, n)
			testing.expect(t, guard[0] == 34 && guard[n + 1] == 56)
			testing.expect(t, bytes.equal(guard[1:][:n], packed[:]))
			_, err = zstd.compress(s, guard[1:n], src, frame_options = opts)
			testing.expect_value(t, err, compress.General_Error.Output_Too_Short)
			written, err = zstd.decompress(out, packed[:])
			testing.expect_value(t, err, nil)
			testing.expect(t, bytes.equal(out[:written], src))
		}
	}
	slice.fill(input, 'x')
	testing.expect_value(t, zstd.compress(&packed, input), nil)
	testing.expect(t, len(packed) < 32)
	testing.expect_value(t, zstd.compress_bound(-1), -1)
	testing.expect_value(t, zstd.compress_bound(max(int)), -1)
}

@(test)
zstd_slice_allocations :: proc(t: ^testing.T) {
	s := new(zstd.ZSTD)
	defer free(s)
	input := zstd_tsv_page()
	defer delete(input)
	output := make([]u8, zstd.compress_bound(len(input)))
	defer delete(output)
	for level in ([]zstd.Level{.Fastest, .Default, .Best}) {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, context.allocator)
		defer mem.tracking_allocator_destroy(&track)
		for _ in 0..<3 {
			n: int
			err: zstd.Error
			{
				context.allocator = mem.tracking_allocator(&track)
				n, err = zstd.compress(s, output, input, level)
			}
			testing.expect_value(t, err, nil)
			testing.expect(t, n > 0 && n < len(input))
		}
		testing.expect_value(t, track.total_allocation_count, 0)
	}
}

@(test)
zstd_compress_sequences :: proc(t: ^testing.T) {
	page := zstd_tsv_page()
	defer delete(page)
	for level in 1..=9 {
		packed, out: [dynamic]u8
		defer delete(packed)
		defer delete(out)
		testing.expect_value(t, zstd.compress(&packed, page, zstd.Level(level)), nil)
		testing.expect(t, len(packed) < len(page) / 4)
		testing.expect_value(t, (packed[9] >> 1) & 3, 2)
		testing.expect_value(t, zstd.decompress(&out, packed[:]), nil)
		testing.expect(t, bytes.equal(out[:], page))
	}
}

// Inspect encoder choices without relying on the decoder's entropy tables.
Zstd_Modes :: struct {
	literals, sequences: [4]int,
	direct, compressed:  int,
	single, four:        int,
}

zstd_modes :: proc(m: ^Zstd_Modes, frame: []u8) {
	le :: proc(data: []u8, n: int) -> u64 {
		v: u64
		for b, i in data[:n] {
			v |= u64(b) << uint(8 * i)
		}
		return v
	}
	desc := frame[4]
	width := [4]int{0, 1, 2, 4}
	pos := 5 + width[desc & 3] + int(desc & 32 == 0)
	if desc & 32 != 0 || desc >> 6 != 0 {
		pos += 1 << (desc >> 6)
	}
	last := false
	for !last {
		header := le(frame[pos:], 3)
		last = header & 1 != 0
		block := (header >> 1) & 3
		n := 1 if block == 1 else int(header >> 3)
		src := frame[pos + 3:][:n]
		pos += 3 + n
		if block != 2 {
			continue
		}
		kind := src[0] & 3
		format := (src[0] >> 2) & 3
		m.literals[kind] += 1
		if kind < 2 {
			widths := [4]int{1, 2, 1, 3}
			h := widths[format]
			size := int(le(src, h) >> (3 if h == 1 else 4))
			src = src[h + (1 if kind == 1 else size):]
		} else {
			widths := [4]int{3, 3, 4, 5}
			h := widths[format]
			if kind == 2 {
				m.direct += int(src[h] >= 128)
				m.compressed += int(src[h] < 128)
			}
			m.single += int(format == 0)
			m.four += int(format != 0)
			src = src[h + int(le(src, h) >> uint(4 * h + 2)):]
		}
		if src[0] != 0 {
			modes := src[1 if src[0] < 128 else (2 if src[0] < 255 else 3)]
			for shift in ([]u8{2, 4, 6}) {
				m.sequences[(modes >> shift) & 3] += 1
			}
		}
	}
}

@(test)
zstd_sequence_modes :: proc(t: ^testing.T) {
	data := make([]u8, 4 * zstd.BLOCK_SIZE_MAX)
	defer delete(data)
	page := zstd_tsv_page()
	defer delete(page)
	for &b, i in data {
		b = u8((i / 16) >> uint((i % 2) * 8)) if i % 16 < 2 else u8(i % 16)
	}
	m: Zstd_Modes
	for input in ([][]u8{data[:64], data, page}) {
		packed, out: [dynamic]u8
		defer delete(packed)
		defer delete(out)
		testing.expect_value(t, zstd.compress(&packed, input), nil)
		testing.expect_value(t, zstd.decompress(&out, packed[:]), nil)
		testing.expect(t, bytes.equal(out[:], input))
		zstd_modes(&m, packed[:])
	}
	for count, i in m.sequences {
		testing.expectf(t, count > 0, "Missing FSE mode %d in %v", i, m.sequences)
	}
}

@(test)
zstd_direct_huffman :: proc(t: ^testing.T) {
	data: [800]u8
	v := u32(105)
	for &b in data {
		v = v * 1664525 + 1013904223
		b = u8(v >> 29)
	}
	m: Zstd_Modes
	packed, out: [dynamic]u8
	defer delete(packed)
	defer delete(out)
	testing.expect_value(t, zstd.compress(&packed, data[:]), nil)
	testing.expect_value(t, zstd.decompress(&out, packed[:]), nil)
	testing.expect(t, bytes.equal(out[:], data[:]))
	zstd_modes(&m, packed[:])
	testing.expect_value(t, m.direct, 1)
	testing.expect_value(t, m.single, 1)
}

@(test)
zstd_four_way_huffman :: proc(t: ^testing.T) {
	data := make([]u8, 3 * zstd.BLOCK_SIZE_MAX + 97)
	defer delete(data)
	v := u32(77)
	for &b in data {
		v = v * 1664525 + 1013904223
		b = 192 + u8(v >> 26)
	}
	m: Zstd_Modes
	for n in ([]int{1023, 1024, 1025, 1026, 1027, 16383, 16384, 16385, len(data)}) {
		packed, out: [dynamic]u8
		defer delete(packed)
		defer delete(out)
		testing.expect_value(t, zstd.compress(&packed, data[:n]), nil)
		testing.expect_value(t, zstd.decompress(&out, packed[:]), nil)
		testing.expect(t, bytes.equal(out[:], data[:n]))
		zstd_modes(&m, packed[:])
	}
	testing.expect(t, m.four > 0 && m.compressed > 0)
	testing.expectf(t, m.literals[3] > 0, "Expected treeless literals in %v", m.literals)
}

@(test)
zstd_compress_limits :: proc(t: ^testing.T) {
	GE :: compress.General_Error
	packed: [dynamic]u8
	defer delete(packed)
	for opts in ([]compress.Options{{max_memory = -1}, {chunk_size = -1}, {max_output_size = -1}, {progress_interval = -1}}) {
		testing.expect_value(t, zstd.compress(&packed, nil, options = opts), GE.Incompatible_Options)
	}
	testing.expect_value(t, zstd.compress_to_dynamic(nil, nil), GE.Incompatible_Options)
	_, err := zstd.compress_to_slice(nil, nil, nil)
	testing.expect_value(t, err, GE.Incompatible_Options)
	testing.expect_value(t, zstd.compress(&packed, ZSTD_SAMPLE, options = {max_memory = size_of(zstd.ZSTD)}), GE.Memory_Limit_Exceeded)
	testing.expect_value(t, zstd.compress(&packed, ZSTD_SAMPLE), nil)
	size := len(packed)
	testing.expect_value(t, zstd.compress(&packed, ZSTD_SAMPLE, options = {max_output_size = size}), nil)
	testing.expect_value(t, zstd.compress(&packed, ZSTD_SAMPLE, options = {max_output_size = size - 1}), GE.Output_Too_Short)
	testing.expect_value(t, len(packed), 0)
	for level in ([]int{-100, 0, 1, 9, 123}) {
		reference: [dynamic]u8
		defer delete(reference)
		testing.expect_value(t, zstd.compress(&packed, ZSTD_SAMPLE, zstd.Level(level)), nil)
		testing.expect_value(t, zstd.compress(&reference, ZSTD_SAMPLE, zstd.Level(clamp(level, 1, 9))), nil)
		testing.expect(t, bytes.equal(packed[:], reference[:]))
	}
}

@(test)
zstd_compress_progress :: proc(t: ^testing.T) {
	page := zstd_tsv_page()
	defer delete(page)
	log: Ppmd_Progress_Log
	defer delete(log.calls)
	packed, out: [dynamic]u8
	defer delete(packed)
	defer delete(out)
	size := i64(len(page))
	for cancel in ([]int{0, 2}) {
		log.cancel_at = cancel
		opts := ppmd_progress_options(&log, {progress_interval = 1})
		err := zstd.compress(&packed, page, options = opts)
		ppmd_progress_expect(t, "compress", log.calls[:], size, -1, size, -1)
		if cancel != 0 {
			testing.expect_value(t, err, compress.General_Error.Canceled)
			testing.expect_value(t, len(packed), 0)
		} else {
			testing.expect_value(t, err, nil)
			codec_progress_expect_last(t, "compress", log.calls[:], size, i64(len(packed)))
			opts = ppmd_progress_options(&log, {progress_interval = len(page) + 1})
			testing.expect_value(t, zstd.decompress(&out, packed[:], options = opts), nil)
			codec_progress_expect_last(t, "decode", log.calls[:], i64(len(packed)), size)
		}
		clear(&packed)
		aw := Append_Writer{&packed, -1}
		w: zstd.Writer
		defer zstd.writer_destroy(&w)
		opts = ppmd_progress_options(&log, {chunk_size = 8192, max_output_size = 1})
		testing.expect_value(t, zstd.writer_init(&w, append_writer(&aw), input_size = size, options = opts), nil)
		n, write_err := zstd.writer_write(&w, page)
		if cancel != 0 {
			testing.expect_value(t, write_err, compress.General_Error.Canceled)
			testing.expect_value(t, zstd.writer_finish(&w), write_err)
			testing.expect(t, n < len(page))
		} else {
			testing.expect_value(t, write_err, nil)
			testing.expect_value(t, zstd.writer_finish(&w), nil)
			ppmd_progress_expect(t, "writer", log.calls[:], size, -1, size, i64(len(packed)))
			codec_progress_expect_last(t, "writer", log.calls[:], size, i64(len(packed)))
		}
	}
}
