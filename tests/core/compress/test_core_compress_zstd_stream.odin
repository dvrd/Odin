package test_core_compress

import "base:runtime"
import "core:bytes"
import "core:compress"
import "core:compress/zstd"
import "core:io"
import "core:os"
import "core:slice"
import "core:strings"
import "core:testing"

zstd_unpack :: proc(mode: Input_Mode, ctx: ^compress.Context, output: ^[dynamic]byte, expected := -1, options := compress.Options{}, dictionary: []u8 = nil) -> (err: compress.Error) {
	switch mode {
	case .One_Shot:
		return zstd.decompress(ctx, expected, options, dictionary)
	case .Writer:
		w := Append_Writer{out = output, fail_at = -1}
		return zstd.decompress_to_writer_with_dictionary(append_writer(&w), ctx, expected, options, dictionary)
	case .Reader:
		r: zstd.Reader
		defer zstd.reader_destroy(&r)
		zstd.reader_init_with_dictionary(&r, ctx, expected, options, dictionary) or_return
		return input_drain(&r, zstd.reader_read, output)
	}
	return nil
}

@(test)
zstd_skip_across_buffer :: proc(t: ^testing.T) {
	// The 64 KiB of metadata crosses the default input buffer. The
	// first frame leaves the stream partway through the metadata.
	TEXT :: "The frame has an omitted content size"
	frame: [dynamic]byte
	defer delete(frame)
	err := zstd.compress(&frame, transmute([]byte)string(TEXT), frame_options = {flags = {.Content_Checksum}})
	if !testing.expect_value(t, err, nil) {
		return
	}
	skip := [?]byte{0x50, 0x2a, 0x4d, 0x18, 0, 0, 1, 0}
	end := len(frame) + len(skip) + 65536
	packed := make([]byte, end + len(frame))
	defer delete(packed)
	copy(packed, frame[:])
	copy(packed[len(frame):], skip[:])
	copy(packed[end:], frame[:])

	Source :: struct {
		name:   string,
		stream: io.Stream,
	}
	for input in ([][]byte{packed, packed[:end], packed[:end - 1]}) {
		b: bytes.Buffer
		bytes.buffer_init(&b, input)
		defer bytes.buffer_destroy(&b)
		r: bytes.Reader
		f, create_err := os.create_temp_file("", "odin-zstd-skip-*")
		if !testing.expect_value(t, create_err, nil) {
			return
		}
		name := strings.clone(os.name(f), context.temp_allocator)
		defer os.remove(name)
		defer os.close(f)
		file := os.to_stream(f)
		_, write_err := io.write_full(file, input)
		testing.expect_value(t, write_err, nil)
		_, seek_err := io.seek(file, 0, .Start)
		testing.expect_value(t, seek_err, nil)

		for src in ([]Source{
			{"bytes.Buffer", bytes.buffer_to_stream(&b)},
			{"bytes.Reader", bytes.reader_init(&r, input)},
			{"os.File",      file},
		}) {
			output: [dynamic]byte
			defer delete(output)
			ctx := compress.init_context(src.stream, &output)
			defer compress.destroy_context(&ctx)
			want := TEXT + TEXT if len(input) > end else TEXT
			want_err: compress.Error
			if len(input) < end {
				want_err = compress.General_Error.Stream_Too_Short
			}
			decode_err := zstd.decompress(&ctx)
			testing.expectf(t, decode_err == want_err, "%s, %d bytes: got %v, want %v", src.name, len(input), decode_err, want_err)
			testing.expectf(t, string(output[:]) == want, "%s: decoded %d of %d bytes", src.name, len(output), len(want))
		}
	}
}

@(test)
zstd_stream_frames :: proc(t: ^testing.T) {
	// Replace the single-segment size with a 128 KiB window. Force the history to
	// slide twice while checking the same content checksum.
	repeat := ZSTD_VECTOR_REPEAT_3
	skip := [?]byte{0x5f, 0x2a, 0x4d, 0x18, 3, 0, 0, 0, 'x', 'y', 'z'}
	tail := [?]byte{'O', 'd', 'i', 'n', '!'}
	packed: [dynamic]byte
	defer delete(packed)
	append(&packed, ..repeat[:4])
	append(&packed, 4, 0x38)
	append(&packed, ..repeat[9:])
	append(&packed, ..skip[:])
	append(&packed, ..ZSTD_VECTOR_EMPTY_1)
	append(&packed, ..ZSTD_VECTOR_BYTE_3)

	want := make([]byte, 393_292)
	defer delete(want)
	for &b, i in want {
		b = byte((i % 37) * 7)
	}
	want[len(want) - 1] = 'Z'
	zstd_check_frame(t, packed[:], string(want))
	append(&packed, ..tail[:])
	{
		output: [dynamic]byte
		defer delete(output)
		testing.expect_value(t, zstd.decompress(&output, packed[:]), zstd.ZSTD_Error.Invalid_Magic)
	}

	window := make([]byte, 2 * zstd.BLOCK_SIZE_MAX)
	defer delete(window)
	for kind in Stream_Kind {
		for mode in Input_Mode {
			for caller_buffer in ([]bool{false, true}) {
				input := packed[:]
				br: bytes.Reader
				tr: Trickle_Reader
				output: [dynamic]byte
				defer delete(output)
				ctx := stream_test_context(kind, &input, &br, &tr, &output)
				defer compress.destroy_context(&ctx)
				opts := compress.Options{max_memory = len(window) + 1024, chunk_size = 1001}
				if caller_buffer {
					opts.buffer = window
				}
				err := zstd_unpack(mode, &ctx, &output, -1, opts)
				testing.expectf(t, err == nil && bytes.equal(output[:], want), "%v %v: %v, %v bytes", kind, mode, err, len(output))
				testing.expect_value(t, ctx.bytes_written, i64(len(want)))
				rest: [len(tail)]byte
				testing.expect_value(t, compress.read_slice(&ctx, rest[:]), nil)
				testing.expect_value(t, rest, tail)
			}
		}
	}
}

@(test)
zstd_sizes_and_limits :: proc(t: ^testing.T) {
	GE :: compress.General_Error
	Case :: struct {
		expected: int,
		options:  compress.Options,
		want:     compress.Error,
	}
	cases := [?]Case{
		{-1,   {},                        nil},
		{1024, {},                        nil},
		{0,    {},                        GE.Size_Mismatch},
		{1023, {},                        GE.Size_Mismatch},
		{1025, {},                        GE.Size_Mismatch},
		{1024, {max_output_size = 1023},  GE.Output_Too_Short},
		{-1,   {max_output_size = 1023},  GE.Output_Too_Short},
		{-1,   {max_output_size = 1024},  nil},
		{-1,   {max_memory = -1},         GE.Incompatible_Options},
		{-1,   {max_output_size = -1},    GE.Incompatible_Options},
		{-1,   {chunk_size = -1},         GE.Incompatible_Options},
		{-1,   {progress_interval = -1},  GE.Incompatible_Options},
	}
	// The same run, with and without a frame content size.
	unknown := [?]byte{0x28, 0xb5, 0x2f, 0xfd, 0, 0, 3, 32, 0, 'a'}
	for packed in ([][]byte{ZSTD_VECTOR_RUN_9, unknown[:]}) {
		for c in cases {
			for mode in Input_Mode {
				input := packed
				output: [dynamic]byte
				defer delete(output)
				ctx := compress.init_context(&input, &output)
				err := zstd_unpack(mode, &ctx, &output, c.expected, c.options)
				testing.expectf(t, err == c.want, "%v, expected size %v: got %v, want %v", mode, c.expected, err, c.want)
				if err == nil {
					testing.expect_value(t, len(output), 1024)
				}
			}
		}
	}

	input := ZSTD_VECTOR_RUN_9
	testing.expect_value(t, zstd.decompress_from_bytes(nil, input), GE.Incompatible_Options)
	ctx := compress.init_context(&input)
	testing.expect_value(t, zstd.decompress(&ctx), GE.Incompatible_Options)
	dst: [1024]byte
	_, err := zstd.decompress_to_slice(dst[:], input, {max_output_size = 1023})
	testing.expect_value(t, err, GE.Output_Too_Short)

	output := make([dynamic]byte, 1025)
	defer delete(output)
	start := raw_data(output)
	testing.expect_value(t, zstd.decompress(&output, input, 1024), nil)
	testing.expect_value(t, len(output), 1024)
	testing.expect(t, start == raw_data(output))
	for mode in ([]Input_Mode{.Writer, .Reader}) {
		for opts in ([]compress.Options{{max_memory = 1023}, {buffer = dst[:1023]}}) {
			clear(&output)
			ctx = compress.init_context(&input)
			want := GE.Memory_Limit_Exceeded if opts.buffer == nil else GE.Incompatible_Options
			testing.expect_value(t, zstd_unpack(mode, &ctx, &output, options = opts), want)
			testing.expect_value(t, len(output), 0)
		}
	}
}

// Run with -define:COMPRESS_MEMORY_MAX=1048576 to make the default working
// memory limit smaller than the advertised window. Only an explicit limit
// rejects the window itself. The single RLE block needs just 37 bytes.
@(test)
zstd_advertised_window :: proc(t: ^testing.T) {
	input := []byte{0x28, 0xb5, 0x2f, 0xfd, 0, 0x58, 0x2b, 1, 0, 'a'}
	expected: [37]byte
	slice.fill(expected[:], 'a')
	for limit in ([]int{0, 1 << 20, 2 << 20}) {
		options := compress.Options{max_memory = limit}
		want: compress.Error
		if limit == 1 << 20 {
			want = compress.General_Error.Memory_Limit_Exceeded
		}
		dst: [37]byte
		n, err := zstd.decompress(dst[:], input, options)
		testing.expect_value(t, err, want)
		if err == nil {
			testing.expect(t, bytes.equal(dst[:n], expected[:]))
		}
		output: [dynamic]byte
		defer delete(output)
		testing.expect_value(t, zstd.decompress(&output, input, options = options), want)
		if want == nil {
			testing.expect(t, bytes.equal(output[:], expected[:]))
		}
		for mode in Input_Mode {
			clear(&output)
			ctx := compress.init_context(&input, &output)
			testing.expect_value(t, zstd_unpack(mode, &ctx, &output, options = options), want)
			if want == nil {
				testing.expect(t, bytes.equal(output[:], expected[:]))
			}
		}
	}
}

@(test)
zstd_working_memory :: proc(t: ^testing.T) {
	// This frame's 113 bytes are all Huffman literals. Dynamic output doesn't
	// count against max_memory, but the literals and a reader's window do.
	input := ZSTD_VECTOR_DIGITS_3
	output: [dynamic]byte
	defer delete(output)
	for mode in Input_Mode {
		limit := 113 if mode == .One_Shot else 226
		for budget in ([]int{limit - 1, limit}) {
			clear(&output)
			ctx := compress.init_context(&input, &output)
			err := zstd_unpack(mode, &ctx, &output, options = {max_memory = budget})
			if budget < limit {
				testing.expect_value(t, err, compress.General_Error.Memory_Limit_Exceeded)
			} else {
				testing.expect_value(t, err, nil)
				testing.expect_value(t, len(output), 113)
			}
		}
	}

	// A header alone mustn't cause a window or an output reservation of its advertised size.
	large := []byte{0x28, 0xb5, 0x2f, 0xfd, 0xa0, 0, 0, 0, 16}
	for mode in Input_Mode {
		dst: [dynamic]byte
		defer delete(dst)
		ctx := compress.init_context(&large, &dst)
		testing.expect_value(t, zstd_unpack(mode, &ctx, &dst), compress.General_Error.Stream_Too_Short)
		testing.expect_value(t, cap(dst), 0)
	}
}

@(test)
zstd_stream_errors :: proc(t: ^testing.T) {
	data := slice.clone(ZSTD_VECTOR_RUN_9)
	defer delete(data)
	data[len(data) - 1] ~= 1
	ctx := compress.init_context(&data)
	r: zstd.Reader
	defer zstd.reader_destroy(&r)
	testing.expect_value(t, zstd.reader_init(&r, &ctx), nil)
	output, final := empty_read_drain(t, "zstd", &r, zstd.reader_read,
		proc(r: ^zstd.Reader) -> bool { return r.flushed < r.written },
		proc(r: ^zstd.Reader) -> compress.Error { return r.err })
	defer delete(output)
	testing.expect_value(t, len(output), 1024)
	testing.expect_value(t, final, zstd.ZSTD_Error.Content_Checksum_Failed)
	_, again := zstd.reader_read(&r, nil)
	testing.expect_value(t, again, final)

	for mode in Input_Mode {
		for fail in ([]io.Error{.Permission_Denied, .None, .EOF}) {
			tr := Stall_Reader{data = data[:13], chunk = 1, fail = fail}
			z := compress.init_context(stall_stream(&tr), &output)
			defer compress.destroy_context(&z)
			want := compress.Error(fail)
			if fail == .None {
				want = io.Error.No_Progress
			} else if fail == .EOF {
				want = compress.General_Error.Stream_Too_Short
			}
			testing.expect_value(t, zstd_unpack(mode, &z, &output), want)
		}
	}
	clear(&output)
	input := ZSTD_VECTOR_RUN_9
	ctx = compress.init_context(&input)
	aw := Append_Writer{out = &output, fail_at = 101}
	testing.expect_value(t, zstd.decompress_to_writer(append_writer(&aw), &ctx), io.Error.Short_Write)
	testing.expect_value(t, len(output), 101)
}

@(test)
zstd_reader_as_stream :: proc(t: ^testing.T) {
	for corrupt in ([]bool{false, true}) {
		input := slice.clone(ZSTD_VECTOR_RUN_9)
		defer delete(input)
		if corrupt {
			input[len(input) - 1] ~= 1
		}
		ctx := compress.init_context(&input)
		r: zstd.Reader
		testing.expect_value(t, zstd.reader_init(&r, &ctx, options = {chunk_size = 7}), nil)
		stream := zstd.reader_to_stream(&r)
		defer io.destroy(stream)
		testing.expect_value(t, io.query(stream), io.Stream_Mode_Set{.Read, .Destroy, .Query})
		output: [1024]byte
		n, err := io.read_full(stream, output[:])
		testing.expect_value(t, n, len(output))
		testing.expect_value(t, err, nil)
		for b in output {
			testing.expect_value(t, b, 'a')
		}
		n, err = io.read(stream, output[:])
		testing.expect_value(t, n, 0)
		testing.expect_value(t, err, io.Error.Unknown if corrupt else io.Error.EOF)
	}
}

@(test)
zstd_progress :: proc(t: ^testing.T) {
	page := zstd_tsv_page()
	defer delete(page)
	for mode in Input_Mode {
		for cancel in ([]bool{false, true}) {
			input := ZSTD_VECTOR_PAGE_3
			output: [dynamic]byte
			defer delete(output)
			ctx := compress.init_context(&input, &output)
			log: Ppmd_Progress_Log
			defer delete(log.calls)
			if cancel {
				log.cancel_at = 2
			}
			opts := ppmd_progress_options(&log, {progress_interval = 1, chunk_size = 4096})
			err := zstd_unpack(mode, &ctx, &output, len(page), opts)
			ppmd_progress_expect(t, "zstd", log.calls[:], i64(len(input)), i64(len(page)), i64(len(input)), i64(len(page)))
			if cancel {
				testing.expect_value(t, err, compress.General_Error.Canceled)
				testing.expect_value(t, len(log.calls), 2)
				testing.expect(t, len(output) < len(page))
			} else {
				testing.expect_value(t, err, nil)
				testing.expect_value(t, len(output), len(page))
			}
			if len(log.calls) > 0 {
				testing.expect_value(t, log.calls[len(log.calls) - 1].bytes_out, i64(len(output)))
			}
			testing.expect(t, bytes.equal(output[:], page[:len(output)]))
		}
	}
}

@(test)
zstd_decoder_compatibility :: proc(t: ^testing.T) {
	// Preserve the original concrete procedure types as well as calls
	// passing an allocator positionally through the overload group.
	to_slice: proc([]u8, []u8, compress.Options) -> (int, zstd.Error) = zstd.decompress_to_slice
	from_bytes: proc(^[dynamic]u8, []u8, int, compress.Options, runtime.Allocator) -> zstd.Error = zstd.decompress_from_bytes
	from_context: proc(^compress.Context, int, compress.Options, runtime.Allocator) -> zstd.Error = zstd.decompress_from_context
	to_writer: proc(io.Writer, ^compress.Context, int, compress.Options, runtime.Allocator) -> zstd.Error = zstd.decompress_to_writer
	init_reader: proc(^zstd.Reader, ^compress.Context, int, compress.Options, runtime.Allocator) -> zstd.Error = zstd.reader_init

	input := ZSTD_VECTOR_BYTE_3
	output: [dynamic]u8
	defer delete(output)
	dst: [1]u8
	a := context.allocator
	n, err := to_slice(dst[:], input, {})
	testing.expect_value(t, err, nil)
	testing.expect_value(t, n, 1)
	testing.expect_value(t, from_bytes(&output, input, -1, {}, a), nil)
	testing.expect_value(t, zstd.decompress(&output, input, -1, {}, a), nil)
	ctx := compress.init_context(&input, &output)
	testing.expect_value(t, from_context(&ctx, -1, {}, a), nil)
	ctx = compress.init_context(&input, &output)
	testing.expect_value(t, zstd.decompress(&ctx, -1, {}, a), nil)
	testing.expect(t, bytes.equal(output[:], dst[:]))
	clear(&output)
	aw := Append_Writer{&output, -1}
	ctx = compress.init_context(&input)
	testing.expect_value(t, to_writer(append_writer(&aw), &ctx, -1, {}, a), nil)
	testing.expect(t, bytes.equal(output[:], dst[:]))
	ctx = compress.init_context(&input)
	r: zstd.Reader
	defer zstd.reader_destroy(&r)
	testing.expect_value(t, init_reader(&r, &ctx, -1, {}, a), nil)
}
