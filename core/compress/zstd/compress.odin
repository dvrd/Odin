package compress_zstd

import "base:runtime"
import "core:compress"
import "core:hash/xxhash"
import "core:math/bits"

// Compresses a byte slice to a Zstandard frame, into a slice or a dynamic array
compress :: proc{compress_to_slice, compress_to_dynamic}

// Returns the most bytes a frame can take for an input size, or -1 if it's out of range
compress_bound :: proc(length: int, frame_options := Frame_Options{flags = DEFAULT_FRAME_FLAGS}) -> int {
	if length < 0 {
		return -1
	}
	// At worst each block is raw, with a three-byte header. An empty frame
	// still needs a last block. Allow for the largest possible frame header.
	blocks := (max(1, length) - 1) / BLOCK_SIZE_MAX + 1
	extra  := 18 + 3 * blocks + (4 if .Content_Checksum in frame_options.flags else 0)
	if length > max(int) - extra {
		return -1
	}
	return length + extra
}

/*
Compresses a byte slice to a Zstandard frame into a slice, using the caller's state

An `output` of at least `compress_bound(len(input), frame_options)` bytes always fits.
The sequence and match tables are freed before returning. The caller's state and
these tables together count against `options.max_memory`.

*Allocates Using Context's Temporary Allocator*

Inputs:
- s: The compressor's state, reset before use
- output: The buffer to compress into, shortened by `options.max_output_size` if set
- input: The data to compress
- level: (default: .Default)
- frame_options: The frame's layout (default: {flags = DEFAULT_FRAME_FLAGS})
- options: Caps the output size and working memory and reports progress (default: {})
- dictionary: Raw content or a formatted dictionary, also needed to decode (default: nil)

Returns:
- written: The compressed size
- err: `.Incompatible_Options` if `s` is nil or an option negative, `.Input_Too_Large`,
  `.Invalid_Dictionary`, `.Dictionary_Mismatch`, `.Memory_Limit_Exceeded`, `.Output_Too_Short`,
  `.Canceled`, an allocation error, or `nil`
*/
compress_to_slice :: proc(s: ^ZSTD, output, input: []u8, level := Level.Default, frame_options := Frame_Options{flags = DEFAULT_FRAME_FLAGS}, options: compress.Options = {}, dictionary: []u8 = nil) -> (written: int, err: Error) {
	if s == nil {
		return 0, General_Error.Incompatible_Options
	}
	zstd_check_options(options) or_return
	if compress_bound(len(input), frame_options) < 0 {
		return 0, ZSTD_Error.Input_Too_Large
	}
	zstd_encoder_init(s, level, frame_options, dictionary) or_return
	limit := len(output)
	if options.max_output_size > 0 {
		limit = min(limit, options.max_output_size)
	}
	runtime.DEFAULT_TEMP_ALLOCATOR_TEMP_GUARD()
	return zstd_encode(s, output[:limit], input, options, context.temp_allocator)
}

/*
Compresses a byte slice to a Zstandard frame into a dynamic array

*Allocates Using Provided Allocator*

Inputs:
- output: Replaced by the compressed data, emptied on error
- input: The data to compress
- level: (default: .Default)
- frame_options: The frame's layout (default: {flags = DEFAULT_FRAME_FLAGS})
- options: Caps the output size and working memory and reports progress (default: {})
- dictionary: As for `compress_to_slice` (default: nil)
- allocator: For the compressor's state and for `output` if it has no allocator yet
  (default: context.allocator)

Returns:
- err: As for `compress_to_slice`, also `.Incompatible_Options` if `output` is nil
*/
compress_to_dynamic :: proc(output: ^[dynamic]u8, input: []u8, level := Level.Default, frame_options := Frame_Options{flags = DEFAULT_FRAME_FLAGS}, options: compress.Options = {}, dictionary: []u8 = nil, allocator := context.allocator) -> (err: Error) {
	if output == nil {
		return General_Error.Incompatible_Options
	}
	clear(output)
	zstd_check_options(options) or_return
	bound := compress_bound(len(input), frame_options)
	if bound < 0 {
		return ZSTD_Error.Input_Too_Large
	}
	context.allocator = allocator
	s := new(ZSTD) or_return
	defer free(s)
	zstd_encoder_init(s, level, frame_options, dictionary) or_return
	non_zero_resize(output, min(bound, compress.output_limit(options))) or_return
	written: int
	written, err = zstd_encode(s, output[:], input, options, allocator)
	non_zero_resize(output, written if err == nil else 0)
	return
}

@(private)
zstd_check_options :: proc(options: compress.Options) -> (err: Error) {
	if options.max_output_size < 0 || options.max_memory < 0 || options.chunk_size < 0 || options.progress_interval < 0 {
		return General_Error.Incompatible_Options
	}
	if compress.memory_limit(options) < size_of(ZSTD) {
		return General_Error.Memory_Limit_Exceeded
	}
	return nil
}

@(private)
zstd_encoder_init :: proc(s: ^ZSTD, level: Level, frame_options: Frame_Options, dictionary: []u8) -> (err: Error) {
	s.params = ZSTD_LEVELS[clamp(level, Level.Fastest, Level.Best)]
	s.flags  = frame_options.flags
	zstd_parse_dictionary(&s.dictionary, dictionary) or_return
	s.id = s.dictionary.id
	if id, ok := frame_options.dictionary_id.?; ok {
		if id != 0 && id != s.id {
			return ZSTD_Error.Dictionary_Mismatch
		}
		s.id = id
	}
	return nil
}

@(private)
zstd_store :: proc "contextless" (dst: []u8, value: u64, width: int) {
	for &b, i in dst[:width] {
		b = u8(value >> (8 * uint(i)))
	}
}

// Single segments have no window descriptor and must give the content size.
// A two-byte content size represents 256 through 65791.
@(private)
zstd_write_header :: proc(s: ^ZSTD, dst: []u8, size: i64) -> int {
	zstd_store(dst, u64(FRAME_MAGIC), 4)
	desc := u8(4 if .Content_Checksum in s.flags else 0)
	known := size >= 0 && .Content_Size in s.flags
	pos := 5
	if known && size <= 1 << s.params.window_log {
		desc |= 32
	} else {
		dst[pos] = (s.params.window_log - 10) << 3
		pos += 1
	}
	if s.id != 0 {
		code := 1 if s.id <= 255 else (2 if s.id <= 65535 else 3)
		width := 1 << uint(code - 1)
		desc |= u8(code)
		zstd_store(dst[pos:], u64(s.id), width)
		pos += width
	}
	if known {
		code := 0 if size < 256 else (1 if size < 65792 else (2 if size <= i64(max(u32)) else 3))
		width := 1 << uint(code)
		desc |= u8(code << 6)
		zstd_store(dst[pos:], u64(size - (256 if width == 2 else 0)), width)
		pos += width
	}
	dst[4] = desc
	return pos
}

@(private)
zstd_encode_block :: proc(s: ^ZSTD, data: []u8, start: int, last: bool) -> []u8 {
	input := data[start:]
	size := len(input)
	header := u64(size) << 3 | u64(last)
	rle := size > 1
	for b in input {
		if b != input[0] {
			rle = false
			break
		}
	}
	// The index advances even for a raw block. Repeat offsets and entropy
	// tables only change when their compressed representation is emitted.
	zstd_normalize(s)
	if rle {
		zstd_index(s, data, start, start, len(data))
		header |= 2
		s.block[3] = input[0]
		size = 1
	} else if n := zstd_compressed_block(s, data, start); n > 0 {
		size = n
		header = u64(size) << 3 | 4 | u64(last)
	} else {
		copy(s.block[3:], input)
	}
	s.position += u32(len(input))
	zstd_store(s.block[:], header, 3)
	return s.block[:3 + size]
}

@(private)
zstd_encode :: proc(s: ^ZSTD, dst, input: []u8, options: compress.Options, allocator: runtime.Allocator) -> (written: int, err: Error) {
	defer zstd_free_tables(s, allocator)
	zstd_allocate_tables(s, len(input), compress.memory_limit(options), allocator) or_return
	zstd_reset(s)
	header: [18]u8
	pos := zstd_write_header(s, header[:], i64(len(input)))
	if pos > len(dst) {
		return 0, General_Error.Output_Too_Short
	}
	copy(dst, header[:pos])
	interval := compress.progress_interval(options)
	reported := 0
	start := 0
	for {
		end := start + min(len(input) - start, BLOCK_SIZE_MAX)
		block := zstd_encode_block(s, input[:end], start, end == len(input))
		if len(block) > len(dst) - pos {
			return 0, General_Error.Output_Too_Short
		}
		pos += copy(dst[pos:], block)
		if end == len(input) {
			break
		}
		if end - reported >= interval {
			compress.report_progress(options, i64(end), i64(pos), i64(len(input)), -1) or_return
			reported = end
		}
		start = end
	}
	if .Content_Checksum in s.flags {
		if len(dst) - pos < 4 {
			return 0, General_Error.Output_Too_Short
		}
		zstd_store(dst[pos:], u64(xxhash.XXH64(input)), 4)
		pos += 4
	}
	compress.report_progress(options, i64(len(input)), i64(pos), i64(len(input)), -1) or_return
	return pos, nil
}

@(private)
zstd_table_sizes :: proc(s: ^ZSTD, size: int) -> (heads, links: int) {
	log := u8(bits.log2(u64(max(256, size, len(s.dictionary.content)) - 1))) + 1
	heads = 1 << min(log, s.params.hash_log)
	links = 0 if s.params.chain_log == 0 else 1 << min(log, s.params.chain_log)
	return
}

@(private)
zstd_allocate_tables :: proc(s: ^ZSTD, size, limit: int, allocator := context.allocator) -> (err: Error) {
	s.head, s.chain, s.sequences = nil, nil, nil
	heads, links := zstd_table_sizes(s, size)
	count := min(size, BLOCK_SIZE_MAX) / 3
	if size_of(ZSTD) + (heads + links) * size_of(u32) + count * size_of(ZSTD_Sequence) > limit {
		return General_Error.Memory_Limit_Exceeded
	}
	s.head = non_zero_make([]u32, heads, allocator) or_return
	s.chain = non_zero_make([]u32, links, allocator) or_return
	s.sequences = non_zero_make([]ZSTD_Sequence, count, allocator) or_return
	return nil
}

@(private)
zstd_free_tables :: proc(s: ^ZSTD, allocator := context.allocator) {
	delete(s.head, allocator)
	delete(s.chain, allocator)
	delete(s.sequences, allocator)
	s.head, s.chain, s.sequences = nil, nil, nil
}
