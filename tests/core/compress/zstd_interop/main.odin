// Run from the repository root with ./odin run tests/core/compress/zstd_interop -o:speed.
// Pass -- bench to time all nine levels on text, a binary and compressed data.
// Pass -- params to print the CLI's default strategy for each level.
// Pass -- fixtures to regenerate the small dictionary vectors in tests/core/compress.
package main

import "core:bytes"
import "core:compress"
import "core:compress/zstd"
import "core:fmt"
import "core:io"
import "core:os"
import "core:time"

tool: string
dir: string

run :: proc(args: ..string) {
	fmt.ensuref(try_run(tool, ..args), "Unable to find %s", tool)
}

try_run :: proc(executable: string, args: ..string) -> bool {
	command := make([]string, 1 + len(args), context.temp_allocator)
	command[0] = executable
	copy(command[1:], args)
	p, err := os.process_start({command = command, working_dir = dir, stdout = os.stdout, stderr = os.stderr})
	if err == .Not_Exist {
		return false
	}
	fmt.ensuref(err == nil, "Starting %v failed with %v", command, err)
	state, wait_err := os.process_wait(p)
	fmt.ensuref(wait_err == nil && state.exit_code == 0, "%v failed with %v, %v", command, state, wait_err)
	return true
}

write :: proc(name: string, data: []byte) {
	err := os.write_entire_file(fmt.tprintf("%s/%s", dir, name), data)
	fmt.ensuref(err == nil, "Writing %s failed with %v", name, err)
}

read :: proc(name: string) -> []byte {
	data, err := os.read_entire_file(fmt.tprintf("%s/%s", dir, name), context.temp_allocator)
	fmt.ensuref(err == nil, "Reading %s failed with %v", name, err)
	return data
}

sample :: proc(i: int) -> []byte {
	cities := [?]string{"Caracas", "Mérida", "Málaga", "Maracay", "México", "東京"}
	data := make([dynamic]byte, context.temp_allocator)
	for j in 0..<12 {
		row := fmt.tprintf("record %d\t%s\tshop %d\tunit price %d.%02d\tquantity %d\n",
		                   12 * i + j, cities[(i + j) % len(cities)], i % 7, j + 1, i % 100, j * i % 53)
		append(&data, ..transmute([]byte)row)
	}
	return data[:]
}

train :: proc() {
	args := make([dynamic]string, context.temp_allocator)
	append(&args, "-q", "--train", "--maxdict=2048", "--dictID=123456", "-o", "trained.dict")
	for i in 0..<160 {
		name := fmt.tprintf("sample%d", i)
		write(name, sample(i))
		append(&args, name)
	}
	run(..args[:])
	write("input.txt", sample(247))
	write("raw.dict", sample(12))
	run("-q", "--single-thread", "-3", "-D", "trained.dict", "input.txt", "-o", "trained.zst")
	run("-q", "--single-thread", "-3", "-D", "raw.dict", "input.txt", "-o", "raw.zst")
	run("-q", "--single-thread", "-3", "--no-dictID", "-D", "trained.dict", "input.txt", "-o", "no_id.zst")
	if len(os.args) > 1 && os.args[1] == "fixtures" {
		for name in ([]string{"trained.dict", "raw.dict", "trained.zst", "raw.zst", "no_id.zst", "input.txt"}) {
			path := fmt.tprintf("tests/core/compress/zstd_vector_%s", name)
			ensure(os.write_entire_file(path, read(name)) == nil)
		}
	}
}

main :: proc() {
	// process_start searches PATH for a bare command name.
	for path in ([]string{"zstd", "/opt/homebrew/bin/zstd", "/usr/bin/zstd", "/usr/local/bin/zstd"}) {
		if try_run(path, "--version") {
			tool = path
			fmt.printf("Using %s for reference frames\n", tool)
			break
		}
	}
	if tool == "" {
		fmt.println("SKIP zstd interoperability tests (reference zstd executable unavailable)")
		return
	}
	tmp, err := os.make_directory_temp("", "odin-zstd-", context.allocator)
	ensure(err == nil)
	defer delete(tmp)
	defer os.remove_all(tmp)
	dir = tmp
	if len(os.args) > 1 && (os.args[1] == "bench" || os.args[1] == "params") {
		benchmark(os.args[1] == "params")
		return
	}
	train()
	reference_frames()
	free_all(context.temp_allocator)
	verify_frames()
	free_all(context.temp_allocator)
	verify_dictionaries()
	free_all(context.temp_allocator)
	verify_writers()
	free_all(context.temp_allocator)
	verify_mixed()
}

check_decode :: proc(frame, input, dictionary: []u8) {
	dst := make([]byte, len(input))
	defer delete(dst)
	n, err := zstd.decompress(dst, frame, dictionary = dictionary)
	fmt.ensuref(err == nil && n == len(input) && bytes.equal(dst, input), "Slice decoded %d bytes, %v", n, err)
	out: [dynamic]byte
	defer delete(out)
	ensure(zstd.decompress(&out, frame, dictionary = dictionary) == nil && bytes.equal(out[:], input))
	src, sink: bytes.Buffer
	bytes.buffer_init(&src, frame)
	defer bytes.buffer_destroy(&src)
	defer bytes.buffer_destroy(&sink)
	buf: [37]byte
	ctx := compress.init_context(bytes.buffer_to_stream(&src), &out, buf[:])
	defer compress.destroy_context(&ctx)
	ensure(zstd.decompress(&ctx, dictionary = dictionary) == nil && bytes.equal(out[:], input))
	data := frame
	ctx = compress.init_context(&data)
	ensure(zstd.decompress_to_writer_with_dictionary(bytes.buffer_to_stream(&sink), &ctx, dictionary = dictionary) == nil)
	ensure(bytes.equal(sink.buf[:], input))
	ctx = compress.init_context(&data)
	r: zstd.Reader
	ensure(zstd.reader_init_with_dictionary(&r, &ctx, dictionary = dictionary) == nil)
	defer zstd.reader_destroy(&r)
	pos := 0
	for {
		count, read_err := zstd.reader_read(&r, buf[:])
		ensure(bytes.equal(buf[:count], input[pos:][:count]))
		pos += count
		if read_err == io.Error.EOF {
			break
		}
		ensure(read_err == nil && count > 0)
	}
	ensure(pos == len(input))
}

reference_frames :: proc() {
	input := read("input.txt")
	count := 0
	for level in ([]string{"-1", "-3", "-9", "-19", "--fast=3"}) {
		for name in ([]string{"", "raw.dict", "trained.dict", "no_id"}) {
			for checksum in ([]string{"--check", "--no-check"}) {
				args := make([dynamic]string, context.temp_allocator)
				append(&args, "-qf", "--single-thread", level, checksum, "input.txt", "-o", "ref.zst")
				dict: []u8
				if name != "" {
					path := "trained.dict" if name == "no_id" else name
					dict = read(path)
					append(&args, "-D", path)
					if name == "no_id" {
						append(&args, "--no-dictID")
					}
				}
				run(..args[:])
				check_decode(read("ref.zst"), input, dict)
				verify(read("ref.zst"), input, "trained.dict" if name == "no_id" else name)
				count += 1
			}
		}
	}
	// Explicitly omit the content size on multi-block inputs.
	large := make([dynamic]u8, context.temp_allocator)
	for i in 1000..<2250 {
		append(&large, ..sample(i))
	}
	write("large", large[:])
	for level in ([]string{"-1", "-3", "-9", "-19"}) {
		for name in ([]string{"raw.dict", "trained.dict"}) {
			run("-qf", "--no-content-size", "--single-thread", level, "-D", name, "large", "-o", "ref.zst")
			check_decode(read("ref.zst"), large[:], read(name))
			verify(read("ref.zst"), large[:], name)
			count += 1
		}
	}
	fmt.printf("Decoded %d reference frames on all five paths\n", count)
}

verify :: proc(frames, input: []u8, dictionary := "") {
	write("frames.zst", frames)
	args := make([dynamic]string, context.temp_allocator)
	append(&args, "-qf", "-d", "frames.zst", "-o", "decoded")
	if dictionary != "" {
		append(&args, "-D", dictionary)
	}
	run(..args[:])
	ensure(bytes.equal(read("decoded"), input))
	args[1] = "-t"
	run(..args[:])
}

verify_frames :: proc() {
	data := make([]byte, 262150)
	defer delete(data)
	for &b, i in data[:131073] {
		b = u8(i * 29)
	}
	packed, frames, input: [dynamic]u8
	defer delete(packed)
	defer delete(frames)
	defer delete(input)
	ascii: [800]u8
	v := u32(105)
	for &b in ascii {
		v = v * 1664525 + 1013904223
		b = u8(v >> 29)
	}
	high := make([]u8, 3 * zstd.BLOCK_SIZE_MAX + 97, context.temp_allocator)
	for &b in high {
		v = v * 1664525 + 1013904223
		b = 192 + u8(v >> 26)
	}
	records := make([dynamic]u8, context.temp_allocator)
	for i in 300..<850 {
		append(&records, ..sample(i))
	}
	count := 0
	for level in 1..=9 {
		for flags in ([]zstd.Frame_Flags{{}, {.Content_Size}, {.Content_Checksum}, zstd.DEFAULT_FRAME_FLAGS}) {
			ensure(zstd.compress(&packed, high, zstd.Level(level), {flags = flags}) == nil)
			append(&frames, ..packed[:])
			append(&input, ..high)
			count += 1
			ensure(zstd.compress(&packed, ascii[:], zstd.Level(level), {flags = flags}) == nil)
			append(&frames, ..packed[:])
			append(&input, ..ascii[:])
			count += 1
			ensure(zstd.compress(&packed, records[:], zstd.Level(level), {flags = flags}) == nil)
			append(&frames, ..packed[:])
			append(&input, ..records[:])
			count += 1
			for size in ([]int{0, 1, 2, 31, 32, 255, 256, 1023, 1024, 65535, 65536, 65791, 65792, 131071, 131072, 131073, len(data)}) {
				ensure(zstd.compress(&packed, data[:size], zstd.Level(level), {flags = flags}) == nil)
				append(&frames, ..packed[:])
				append(&input, ..data[:size])
				count += 1
			}
		}
	}
	verify(frames[:], input[:])
	check_decode(frames[:], input[:], nil)
	fmt.printf("Verified %d Odin frames with zstd -t and byte comparison\n", count)
}

verify_dictionaries :: proc() {
	records := sample(247)
	trained := read("trained.dict")
	count := 0
	for id in ([]u32{0, 19, 65535, 123456}) {
		dict := read("raw.dict") if id == 0 else trained
		if id != 0 {
			for i in 0..<4 {
				dict[4 + i] = u8(id >> uint(i * 8))
			}
		}
		write("test.dict", dict)
		run_literals: [62]u8
		run_literals[0], run_literals[1] = 255, 255
		copy(run_literals[2:], dict[120:180])
		packed, frames, input: [dynamic]u8
		defer delete(packed)
		defer delete(frames)
		defer delete(input)
		for level in 1..=9 {
			for flags in ([]zstd.Frame_Flags{{}, {.Content_Size}, {.Content_Checksum}, zstd.DEFAULT_FRAME_FLAGS}) {
				for mode in ([]Maybe(u32){nil, u32(0), id}) {
					opts := zstd.Frame_Options{flags = flags, dictionary_id = mode}
					for src in ([][]u8{records, records[:128], run_literals[:], dict[len(dict) - 202:], dict[120:180]}) {
						err := zstd.compress(&packed, src, zstd.Level(level), opts, dictionary = dict)
						fmt.ensuref(err == nil, "Encoding with dictionary %d failed with %v", id, err)
						append(&frames, ..packed[:])
						append(&input, ..src)
						count += 1
					}
				}
			}
		}
		verify(frames[:], input[:], "test.dict")
		check_decode(frames[:], input[:], dict)
	}
	fmt.printf("Verified %d dictionary frames with zstd -t and byte comparison\n", count)
}

verify_writers :: proc() {
	data := make([dynamic]byte, context.temp_allocator)
	for i in 700..<1170 {
		append(&data, ..sample(i))
	}
	count := 0
	for name in ([]string{"", "raw.dict", "trained.dict"}) {
		dict := read(name) if name != "" else nil
		packed: bytes.Buffer
		defer bytes.buffer_destroy(&packed)
		expected: [dynamic]byte
		defer delete(expected)
		for level in 1..=9 {
			for flags in ([]zstd.Frame_Flags{{}, {.Content_Size}, {.Content_Checksum}, zstd.DEFAULT_FRAME_FLAGS}) {
				w: zstd.Writer
				dst := bytes.buffer_to_stream(&packed)
				ensure(zstd.writer_init(&w, dst, zstd.Level(level), {flags = flags}, dictionary = dict) == nil)
				defer zstd.writer_destroy(&w)
				for size in ([]i64{-1, i64(len(data))}) {
					ensure(zstd.writer_reset(&w, dst, size) == nil)
					for start := 0; start < len(data); start += 32769 {
						part := data[start:min(len(data), start + 32769)]
						n, err := zstd.writer_write(&w, part)
						ensure(n == len(part) && err == nil)
						if start == 0 || start == 131076 {
							ensure(zstd.writer_flush(&w) == nil)
						}
					}
					ensure(zstd.writer_finish(&w) == nil)
					append(&expected, ..data[:])
					count += 1
				}
			}
		}
		verify(packed.buf[:], expected[:], name)
		check_decode(packed.buf[:], expected[:], dict)
	}
	fmt.printf("Verified %d flushed writer frames with zstd -t and byte comparison\n", count)
}

// Compare in-memory compression. The CLI's benchmark excludes process startup
// and file I/O. The Odin loop reuses the destination and caller's state.
benchmark :: proc(params_only: bool) {
	binary, err := os.read_entire_file("./odin", context.allocator)
	ensure(err == nil)
	defer delete(binary)
	write("binary", binary)
	fmt.printf("ZSTD %d bytes, Reader %d bytes, Writer %d bytes\n", size_of(zstd.ZSTD), size_of(zstd.Reader), size_of(zstd.Writer))
	if params_only {
		for i in 1..=9 {
			run("-f", "--show-default-cparams", fmt.tprintf("-%d", i), "binary")
		}
		return
	}
	run("-qf", "-3", "--single-thread", "binary", "-o", "compressed")
	text := make([dynamic]byte, 0, 2 << 20)
	defer delete(text)
	for i in 0..<1600 {
		append(&text, ..sample(i))
	}
	write("text", text[:])
	for name in ([]string{"text", "binary", "compressed"}) {
		free_all(context.temp_allocator)
		input := read(name)
		fmt.printf("Corpus %s, %d bytes\n", name, len(input))
		run("-b1e9", "-i1", "--single-thread", name)
		s := new(zstd.ZSTD)
		defer free(s)
		dst := make([]byte, zstd.compress_bound(len(input)))
		defer delete(dst)
		for i in 1..=9 {
			level := zstd.Level(i)
			n, encode_err := zstd.compress(s, dst, input, level)
			ensure(encode_err == nil)
			verify(dst[:n], input)
			check_decode(dst[:n], input, nil)
			run("-qf", "--single-thread", fmt.tprintf("-%d", i), name, "-o", "reference.zst")
			ref := read("reference.zst")
			check_decode(ref, input, nil)
			verify(ref, input)
			best := 0.0
			for _ in 0..<3 {
				start := time.tick_now()
				count := 0
				for {
					size, pack_err := zstd.compress(s, dst, input, level)
					ensure(pack_err == nil && size == n)
					count += 1
					elapsed := time.tick_since(start)
					if elapsed >= 150 * time.Millisecond {
						speed := f64(count) * f64(len(input)) / time.duration_seconds(elapsed)
						best = max(best, speed / 1e6)
						break
					}
				}
			}
			fmt.printf("%s %d Odin %d %.3fx %.2f MB/s CLI %d %.3fx\n", name, i, n,
			           f64(len(input)) / f64(n), best, len(ref), f64(len(input)) / f64(len(ref)))
		}
	}
}

// Alternate high-entropy blocks, compressible literals and matches against
// earlier raw blocks. Include the window boundary for every preset.
verify_mixed :: proc() {
	seed := u32(0x8878)
	data := make([]byte, (4 << 20) + 1)
	defer delete(data)
	for &b, i in data {
		seed = seed * 1664525 + 1013904223
		block := i / zstd.BLOCK_SIZE_MAX
		switch block % 5 {
		case 0: b = u8(seed >> 24)
		case 1: b = u8(seed >> 26) + 192
		case 2: b = data[i - 2 * zstd.BLOCK_SIZE_MAX]
		case 3: b = u8(i & 1)
		case 4: b = u8(seed >> 24) if seed & 3 == 0 else 'x'
		}
	}
	s := new(zstd.ZSTD)
	defer free(s)
	dst := make([]byte, zstd.compress_bound(len(data)))
	defer delete(dst)
	frames, input: [dynamic]u8
	defer delete(frames)
	defer delete(input)
	count := 0
	for i in 1..=9 {
		level := zstd.Level(i)
		window := zstd.writer_buffer_size(level) - zstd.BLOCK_SIZE_MAX
		clear(&frames)
		clear(&input)
		for size in ([]int{3, 4, 7, 8, 63, 64, 127, 128, window - 1, window, window + 1}) {
			n, err := zstd.compress(s, dst, data[:size], level)
			ensure(err == nil)
			append(&frames, ..dst[:n])
			append(&input, ..data[:size])
			count += 1
		}
		verify(frames[:], input[:])
		check_decode(frames[:], input[:], nil)
		free_all(context.temp_allocator)
	}
	fmt.printf("Verified %d mixed and window-boundary frames with zstd -t and byte comparison\n", count)
}
