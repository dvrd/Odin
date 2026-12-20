package compress_zstd

import "base:runtime"
import "core:compress"
import "core:hash/xxhash"
import "core:slice"

// Decompresses Zstandard frames into a slice or a dynamic array
decompress :: proc{
	decompress_to_slice,
	decompress_from_bytes,
	decompress_from_context,
	decompress_to_slice_with_dictionary,
	decompress_from_bytes_with_dictionary,
	decompress_from_context_with_dictionary,
}

/*
Decompresses Zstandard frames into a slice

Uses up to `BLOCK_SIZE_MAX` bytes on the stack for literals and doesn't allocate.

Inputs:
- output: The buffer to decompress into, shortened by `options.max_output_size` if set
- input: One or more complete frames
- options: Caps output and frame window size and reports progress (default: {})

Returns:
- written: The number of bytes decoded in complete blocks
- err: `.Incompatible_Options` if an option is negative, `.Output_Too_Short`, `.Size_Mismatch`,
  `.Stream_Too_Short`, `.Memory_Limit_Exceeded`, a `ZSTD_Error` for corrupt data or a dictionary, `.Canceled`, or `nil`
*/
decompress_to_slice :: proc(output, input: []u8, options: compress.Options = {}) -> (written: int, err: Error) {
	return decompress_to_slice_with_dictionary(output, input, options, nil)
}

/*
Decompresses Zstandard frames into a slice using a dictionary

Inputs:
- As for `decompress_to_slice`
- dictionary: Raw content or a formatted Zstandard dictionary

Returns:
- As for `decompress_to_slice`, or a dictionary error if the supplied dictionary is invalid or mismatched
*/
decompress_to_slice_with_dictionary :: proc(output, input: []u8, options: compress.Options = {}, dictionary: []u8) -> (written: int, err: Error) {
	input := input
	z     := compress.init_context_from_slice(&input)
	r: Reader
	zstd_decoder_init(&r, &z, -1, options, dictionary, context.allocator, false) or_return
	literals: [BLOCK_SIZE_MAX]u8 = ---
	r.literals = literals[:]
	r.window   = output
	r.limit    = i64(len(output))
	if options.max_output_size > 0 {
		r.limit = min(r.limit, i64(options.max_output_size))
	}
	err = zstd_decode(&r, true)
	return r.written, err
}

/*
Decompresses Zstandard frames from a byte slice into a dynamic array

*Allocates Using Provided Allocator*

Inputs:
- output: Replaced by the decompressed data
- input: One or more complete frames
- expected_output_size: The exact output size, or -1 if unknown (default: -1)
- options: Caps the output size and working memory and reports progress (default: {})
- allocator: For decoded literals and for `output` if it has no allocator yet (default: context.allocator)

Returns:
- err: As `decompress_from_context`, also `.Invalid_Magic` or `.Stream_Too_Short` for trailing data
*/
decompress_from_bytes :: proc(output: ^[dynamic]u8, input: []u8, expected_output_size := -1, options: compress.Options = {}, allocator := context.allocator) -> (err: Error) {
	return decompress_from_bytes_with_dictionary(output, input, expected_output_size, options, nil, allocator)
}

/*
Decompresses Zstandard frames from a byte slice into a dynamic array using a dictionary

*Allocates Using Provided Allocator*

Inputs:
- As for `decompress_from_bytes`
- dictionary: Raw content or a formatted Zstandard dictionary

Returns:
- As for `decompress_from_bytes`, or a dictionary error if the supplied dictionary is invalid or mismatched
*/
decompress_from_bytes_with_dictionary :: proc(output: ^[dynamic]u8, input: []u8, expected_output_size := -1, options: compress.Options = {}, dictionary: []u8, allocator := context.allocator) -> (err: Error) {
	input := input
	z     := compress.init_context_from_slice(&input, output=output)
	return zstd_decode_to_dynamic(&z, expected_output_size, options, dictionary, allocator, true)
}

/*
Decompresses Zstandard frames from a `compress.Context` into its `output` array

Concatenated frames decode as one. Skippable frames are skipped. Anything after the frames
that doesn't start with a frame magic is left unread in the context.

*Allocates Using Provided Allocator*

Inputs:
- z: The context whose output is replaced by the decompressed data
- expected_output_size: The exact output size across all frames, or -1 if unknown (default: -1)
- options: Caps output and working memory and reports progress (default: {})
- allocator: For blocks, literals and `z.output` if it has no allocator yet
  (default: context.allocator)

Returns:
- err: `.Incompatible_Options` if `z.output` is nil or an option negative, `.Stream_Too_Short`,
  `.Size_Mismatch` for an incorrect expected or declared size, `.Output_Too_Short` past the
  output limit, `.Memory_Limit_Exceeded`, a `ZSTD_Error` for corrupt data or a required dictionary,
  the input stream's error, `.Canceled`, an allocation error, or `nil`
*/
decompress_from_context :: proc(z: ^compress.Context, expected_output_size := -1, options: compress.Options = {}, allocator := context.allocator) -> (err: Error) {
	return decompress_from_context_with_dictionary(z, expected_output_size, options, nil, allocator)
}

/*
Decompresses Zstandard frames from a `compress.Context` into its `output` array using a dictionary

*Allocates Using Provided Allocator*

Inputs:
- As for `decompress_from_context`
- dictionary: Raw content or a formatted Zstandard dictionary

Returns:
- As for `decompress_from_context`, or a dictionary error if the supplied dictionary is invalid or mismatched
*/
decompress_from_context_with_dictionary :: proc(z: ^compress.Context, expected_output_size := -1, options: compress.Options = {}, dictionary: []u8, allocator := context.allocator) -> (err: Error) {
	return zstd_decode_to_dynamic(z, expected_output_size, options, dictionary, allocator, false)
}

@(private)
zstd_decode_to_dynamic :: proc(z: ^compress.Context, expected_output_size: int, options: compress.Options, dictionary: []u8, allocator: runtime.Allocator, whole: bool) -> (err: Error) {
	if z == nil || z.output == nil {
		return General_Error.Incompatible_Options
	}
	context.allocator = allocator
	r: Reader
	zstd_decoder_init(&r, z, expected_output_size, options, dictionary, allocator, false) or_return
	defer reader_destroy(&r)
	clear(z.output)
	defer non_zero_resize(z.output, r.written)
	return zstd_decode(&r, whole)
}

@(private)
zstd_decoder_init :: proc(r: ^Reader, z: ^compress.Context, expected_output_size: int, options: compress.Options, dictionary: []u8, allocator: runtime.Allocator, streaming: bool) -> (err: Error) {
	r^ = {}
	if z == nil || options.max_output_size < 0 || options.max_memory < 0 || options.chunk_size < 0 || options.progress_interval < 0 {
		return General_Error.Incompatible_Options
	}
	zstd_parse_dictionary(&r.dictionary, dictionary) or_return
	r.z                 = z
	r.options           = options
	r.allocator         = allocator
	r.streaming         = streaming
	r.storage.allocator = allocator
	r.scratch.allocator = allocator
	r.expected          = i64(compress.declared_size(expected_output_size))
	r.limit             = i64(compress.output_limit(options))
	if streaming && options.max_output_size == 0 {
		r.limit = max(i64)
	}
	if r.expected >= 0 {
		if r.expected > r.limit {
			return General_Error.Output_Too_Short
		}
		r.limit = r.expected
	}
	r.total_in = -1
	if options.progress != nil || (!streaming && z.output != nil) {
		r.total_in = i64(compress.input_size(z))
	}
	z.bytes_written = 0
	return nil
}

@(private)
zstd_decode :: proc(r: ^Reader, whole: bool) -> (err: Error) {
	interval       := i64(compress.progress_interval(r.options))
	last, reported := i64(0), i64(0)
	for !r.done {
		zstd_next_block(r) or_return
		if r.options.progress != nil && r.total - last >= interval {
			compress.report_progress(r.options, r.consumed, r.total, r.total_in, r.expected) or_return
			last, reported = r.total, r.consumed
		}
	}
	// Only a context can hand a caller the bytes following the last frame.
	if whole && len(r.z.window) > 0 {
		if len(r.z.window) < 4 {
			return General_Error.Stream_Too_Short
		}
		return ZSTD_Error.Invalid_Magic
	}
	if reported < r.consumed {
		return compress.report_progress(r.options, r.consumed, r.total, r.total_in, r.expected)
	}
	return nil
}

// Read a little-endian frame field. Block bitstreams are read separately, from bounded slices.
@(private)
zstd_read_field :: proc(r: ^Reader, width: int) -> (value: u64, err: Error) {
	buf: [8]u8
	if read_err := compress.read_slice(r.z, buf[:width]); read_err != nil {
		return 0, zstd_input_error(read_err)
	}
	r.consumed += i64(width)
	for b, i in buf[:width] {
		value |= u64(b) << (8 * uint(i))
	}
	return value, nil
}

@(private)
zstd_next_frame :: proc(r: ^Reader) -> (err: Error) {
	magic, peek_err := compress.peek_data(r.z, u32le)
	if peek_err != nil && !zstd_input_ended(peek_err) {
		return peek_err
	}
	skip := u32(magic) >= SKIPPABLE_MAGIC_MIN && u32(magic) <= SKIPPABLE_MAGIC_MAX
	if peek_err != nil || (!skip && u32(magic) != FRAME_MAGIC) {
		if r.consumed == 0 {
			if peek_err != nil {
				return General_Error.Stream_Too_Short
			}
			return ZSTD_Error.Invalid_Magic
		}
		r.done = true
		if r.expected >= 0 && r.total != r.expected {
			return General_Error.Size_Mismatch
		}
		return nil
	}
	r.z.window = r.z.window[4:]
	r.consumed += 4
	if skip {
		size := zstd_read_field(r, 4) or_return
		if skip_err := compress.skip(r.z, i64(size)); skip_err != nil {
			return zstd_input_error(skip_err)
		}
		r.consumed += i64(size)
		return nil
	}

	return zstd_frame_header(r)
}

@(private)
zstd_frame_header :: proc(r: ^Reader) -> (err: Error) {
	f := &r.frame
	f.start      = r.total
	f.end        = -1
	f.offsets    = r.dictionary.offsets
	f.dictionary = r.dictionary.content
	// Invalidate the previous tables without clearing thousands of entries on
	// every frame. They can only be reused after they have been rebuilt.
	f.huffman.depth = 0
	f.ll.ready, f.of.ready, f.ml.ready = false, false, false

	desc := zstd_read_field(r, 1) or_return
	if desc & 8 != 0 {
		return ZSTD_Error.Reserved_Bit_Set
	}
	f.checksum = desc & 4 != 0
	if f.checksum {
		xxhash.XXH64_reset_state(&r.digest)
	}
	single := desc & 32 != 0
	if !single {
		window := zstd_read_field(r, 1) or_return
		base   := u64(1) << (10 + (window >> 3))
		f.window_size = base + (base >> 3) * (window & 7)
	}
	dict_width := [4]int{0, 1, 2, 4}
	id         := zstd_read_field(r, dict_width[desc & 3]) or_return
	if id != 0 && len(f.dictionary) == 0 {
		return ZSTD_Error.Dictionary_Required
	}
	if id != 0 && u32(id) != r.dictionary.id {
		return ZSTD_Error.Dictionary_Mismatch
	}
	if r.dictionary.id != 0 {
		f.huffman = r.dictionary.huffman
		f.ll      = r.dictionary.ll
		f.of      = r.dictionary.of
		f.ml      = r.dictionary.ml
	}
	// A single segment always carries a content size and uses it as the window size.
	if single || desc >> 6 != 0 {
		width := 1 << (desc >> 6)
		size  := zstd_read_field(r, width) or_return
		if width == 2 {
			size += 256
		}
		if size > u64(r.limit - r.total) {
			return General_Error.Size_Mismatch if r.expected >= 0 else General_Error.Output_Too_Short
		}
		f.end = r.total + i64(size)
		if single {
			f.window_size = size
		}
	}
	// Check a requested window limit before decoding the first block.
	// Allocations always obey memory_limit, even without an explicit cap.
	if r.options.max_memory > 0 && f.window_size > u64(r.options.max_memory) {
		return General_Error.Memory_Limit_Exceeded
	}
	f.block_max = int(min(f.window_size, BLOCK_SIZE_MAX))
	r.in_frame = true
	return nil
}

// A compressed block's bitstreams run backwards. Borrow the input window when possible,
// otherwise gather just this block, even for a stream whose size is unknown.
@(private)
zstd_block_input :: proc(r: ^Reader, size: int) -> (data: []u8, err: Error) {
	if len(r.z.window) >= size {
		data       = r.z.window[:size]
		r.z.window = r.z.window[size:]
	} else {
		if compress.is_memory_context(r.z) {
			return nil, General_Error.Stream_Too_Short
		}
		if size > compress.memory_limit(r.options) - cap(r.storage) - len(r.literals) {
			return nil, General_Error.Memory_Limit_Exceeded
		}
		non_zero_resize(&r.scratch, size) or_return
		data = r.scratch[:]
		if read_err := compress.read_slice(r.z, data); read_err != nil {
			return nil, zstd_input_error(read_err)
		}
	}
	r.consumed += i64(size)
	return data, nil
}

// Reserve only after reading a block header. A declared size alone mustn't force a large
// allocation, and an existing output array may already have enough space.
@(private)
zstd_grow_output :: proc(r: ^Reader, need: int) -> (err: Error) {
	output := r.z.output
	if need > cap(output) {
		// Grow across frame boundaries to avoid a resize for every small frame.
		size := compress.output_grow_capacity(cap(output), need, int(r.limit))
		if r.written == 0 {
			bound := -1
			if r.total_in >= 0 && r.total_in <= i64(max(int) / compress.ZSTD_EXPANSION_MAX) {
				bound = int(r.total_in) * compress.ZSTD_EXPANSION_MAX
			}
			declared := compress.declared_size(int(r.expected), r.frame.end)
			size = clamp(compress.output_reservation(declared, bound, int(r.total_in)), need, int(r.limit))
		}
		non_zero_reserve(output, size) or_return
	}
	non_zero_resize(output, need) or_return
	r.window = output[:]
	return nil
}

// All output paths decode one block at a time. Only complete blocks become visible, even
// when a later checksum, size check or input read fails.
@(private)
zstd_next_block :: proc(r: ^Reader) -> (err: Error) {
	if !r.in_frame {
		zstd_next_frame(r) or_return
		if !r.in_frame {
			return nil
		}
	}

	f      := &r.frame
	header := zstd_read_field(r, 3) or_return
	kind   := (header >> 1) & 3
	size   := int(header >> 3)
	if kind == 3 {
		return ZSTD_Error.Invalid_Block_Type
	}

	limit    := f.end if f.end >= 0 else r.limit
	overflow := General_Error.Size_Mismatch if f.end >= 0 || r.expected >= 0 else General_Error.Output_Too_Short
	room     := limit - r.total
	if kind != 2 && i64(size) > room {
		return overflow
	}
	if size > f.block_max {
		return ZSTD_Error.Block_Too_Large
	}
	need := size
	data, literals: []u8
	if kind == 2 {
		data     = zstd_block_input(r, size) or_return
		literals = zstd_read_literals(r, &data) or_return
		need     = int(min(room, i64(f.block_max)))
	}

	// Never expose bytes from an earlier frame to a match, even if still in the window.
	keep := int(min(u64(r.total - f.start), f.window_size))
	if r.streaming {
		zstd_stream_room(r, keep, need, room) or_return
	} else if r.z.output != nil {
		zstd_grow_output(r, r.written + need) or_return
	}
	start := r.written
	dst   := r.window[start:][:need]
	switch kind {
	case 0: // Raw
		if read_err := compress.read_slice(r.z, dst); read_err != nil {
			return zstd_input_error(read_err)
		}
		r.consumed += i64(size)
	case 1: // Run-length encoded
		value := zstd_read_field(r, 1) or_return
		slice.fill(dst, u8(value))
	case 2: // Literals and sequences
		f.dst = r.window[start - keep:start + need]
		f.pos = keep
		if block_err := zstd_decode_sequences(f, literals, data); block_err != nil {
			if block_err == General_Error.Output_Too_Short {
				if i64(need) == room {
					return overflow
				}
				return ZSTD_Error.Block_Too_Large
			}
			return block_err
		}
		size = f.pos - keep
	}

	r.written += size
	r.total += i64(size)
	r.z.bytes_written = r.total
	if f.checksum {
		xxhash.XXH64_update(&r.digest, dst[:size])
	}
	if header & 1 != 0 {
		if f.end >= 0 && r.total != f.end {
			return General_Error.Size_Mismatch
		}
		if f.checksum {
			sum := zstd_read_field(r, 4) or_return
			if u32(xxhash.XXH64_digest(&r.digest)) != u32(sum) {
				return ZSTD_Error.Content_Checksum_Failed
			}
		}
		r.in_frame = false
	}
	return nil
}
