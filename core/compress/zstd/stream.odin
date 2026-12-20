package compress_zstd

import "core:compress"
import "core:hash/xxhash"
import "core:io"

/*
Decompresses Zstandard frames from a `compress.Context` to an `io.Writer`

Frames are read as for `decompress_from_context`. The decoder keeps up to a window of history
plus one block of output. It only buffers a compressed input block if it spans input windows.

*Allocates Using Provided Allocator*

Inputs:
- w: Where the decompressed data goes, left open
- z: The input, left open
- expected_output_size: The exact output size, or -1 if unknown (default: -1)
- options: Limits and progress callback as for `reader_init` (default: {})
- allocator: For the window, compressed blocks and literals, freed before returning
  (default: context.allocator)

Returns:
- err: As `reader_init` and `reader_read`, the writer's error, or `nil`
*/
decompress_to_writer :: proc(w: io.Writer, z: ^compress.Context, expected_output_size := -1, options: compress.Options = {}, allocator := context.allocator) -> (err: Error) {
	return decompress_to_writer_with_dictionary(w, z, expected_output_size, options, nil, allocator)
}

/*
Decompresses Zstandard frames from a `compress.Context` to an `io.Writer` using a dictionary

*Allocates Using Provided Allocator*

Inputs:
- As for `decompress_to_writer`
- dictionary: Raw content or a formatted Zstandard dictionary

Returns:
- As for `decompress_to_writer`, or a dictionary error if the supplied dictionary is invalid or mismatched
*/
decompress_to_writer_with_dictionary :: proc(w: io.Writer, z: ^compress.Context, expected_output_size := -1, options: compress.Options = {}, dictionary: []u8, allocator := context.allocator) -> (err: Error) {
	r: Reader
	defer reader_destroy(&r)
	reader_init_with_dictionary(&r, z, expected_output_size, options, dictionary, allocator) or_return
	reported := i64(0)
	for !r.done {
		block_err := zstd_next_block(&r)
		for r.flushed < r.written {
			n := r.written - r.flushed
			if options.chunk_size > 0 {
				n = min(n, options.chunk_size)
			}
			if _, write_err := io.write_full(w, r.window[r.flushed:][:n]); write_err != nil {
				return write_err
			}
			r.flushed += n
			if block_err == nil {
				zstd_reader_progress(&r) or_return
				reported = r.consumed
			}
		}
		if block_err != nil {
			return block_err
		}
	}
	if r.consumed > reported {
		return zstd_reader_progress(&r)
	}
	return nil
}

/*
Sets up a `Reader` that decompresses Zstandard frames from a `compress.Context`

Nothing is read until the first `reader_read`. Use `reader_destroy` when done.

Inputs:
- r: The reader, cleared first
- z: The input, which must stay valid while the reader is used
- expected_output_size: The exact output size, or -1 if unknown (default: -1)
- options: Limits and progress callback (default: {}). Zero `max_output_size` means no limit.
  `buffer` can supply the history and output window. `max_memory` limits both the declared window
  and the total allocated buffer space.
  `chunk_size` limits how much is delivered per read or write.
- allocator: For buffers allocated as blocks need them (default: context.allocator)

Returns:
- err: `.Incompatible_Options` if an option is negative, `.Output_Too_Short` if the expected
  size exceeds the output limit, or `nil`
*/
reader_init :: proc(r: ^Reader, z: ^compress.Context, expected_output_size := -1, options: compress.Options = {}, allocator := context.allocator) -> (err: Error) {
	return reader_init_with_dictionary(r, z, expected_output_size, options, nil, allocator)
}

/*
Sets up a `Reader` that decompresses Zstandard frames from a `compress.Context` using a dictionary

Inputs:
- As for `reader_init`
- dictionary: Raw content or a formatted dictionary, kept valid until destruction

Returns:
- As for `reader_init`, or `.Invalid_Dictionary`
*/
reader_init_with_dictionary :: proc(r: ^Reader, z: ^compress.Context, expected_output_size := -1, options: compress.Options = {}, dictionary: []u8, allocator := context.allocator) -> (err: Error) {
	err      = zstd_decoder_init(r, z, expected_output_size, options, dictionary, allocator, true)
	r.err    = err
	r.window = options.buffer
	return
}

/*
Reads decompressed bytes from a `Reader`, decoding more blocks as needed

Inputs:
- r: The reader
- p: The buffer to fill

Returns:
- n: The bytes read
- err: `.EOF` at the end, `.Incompatible_Options` if `options.buffer` is too small, the errors
  of `decompress_from_context` after any bytes preceding them have been read, or `nil`.
  An error sticks.
*/
reader_read :: proc(r: ^Reader, p: []u8) -> (n: int, err: Error) {
	was_done := r.done
	want     := len(p)
	if r.options.chunk_size > 0 {
		want = min(want, r.options.chunk_size)
	}
	for n < want {
		if r.flushed < r.written {
			copied := copy(p[n:want], r.window[r.flushed:r.written])
			r.flushed += copied
			n += copied
		} else if r.done || r.err != nil {
			break
		} else {
			r.err = zstd_next_block(r)
		}
	}
	if (n > 0 || (r.done && !was_done)) && r.err == nil {
		if r.err = zstd_reader_progress(r); r.err != nil {
			r.flushed = r.written
		}
	}
	if n > 0 || r.flushed < r.written {
		return n, nil
	}
	if r.err != nil {
		return 0, r.err
	}
	if len(p) > 0 && r.done {
		return 0, io.Error.EOF
	}
	return 0, nil
}

// Wraps a `Reader` as an `io.Stream` that reads and destroys it. Errors other than
// `io.Error` read as `.Unknown` and remain available in the reader's `err` field.
reader_to_stream :: proc(r: ^Reader) -> (s: io.Stream) {
	s.data      = r
	s.procedure = zstd_reader_stream_proc
	return
}

// Frees the reader's buffers and leaves its input context and any caller-supplied window alone
reader_destroy :: proc(r: ^Reader) {
	delete(r.storage)
	delete(r.scratch)
	delete(r.literals, r.allocator)
	r^ = {done = true}
}

@(private)
zstd_reader_progress :: proc(r: ^Reader) -> (err: Error) {
	return compress.report_progress(r.options, r.consumed, r.total - i64(r.written - r.flushed), r.total_in, r.expected)
}

// Called only after the previous block has been delivered. Grow with the data actually
// decoded, since the window advertised in the frame header can be much larger than the file.
@(private)
zstd_stream_room :: proc(r: ^Reader, keep, need: int, room: i64) -> (err: Error) {
	if need <= len(r.window) - r.written {
		return nil
	}
	if need > len(r.window) - keep {
		if r.options.buffer != nil {
			return General_Error.Incompatible_Options
		}
		limit := compress.memory_limit(r.options) - cap(r.scratch) - len(r.literals)
		if need > limit - keep {
			return General_Error.Memory_Limit_Exceeded
		}
		limit = keep + int(min(i64(limit - keep), room))
		limit = int(min(u64(limit), r.frame.window_size + u64(r.frame.block_max)))
		size := compress.output_grow_capacity(len(r.window), keep + need, limit)
		non_zero_resize(&r.storage, size) or_return
		r.window = r.storage[:]
	}
	copy(r.window, r.window[r.written - keep:r.written])
	r.written = keep
	r.flushed = keep
	return nil
}

@(private)
zstd_reader_stream_proc :: proc(stream_data: rawptr, mode: io.Stream_Mode, p: []byte, offset: i64, whence: io.Seek_From) -> (n: i64, err: io.Error) {
	r := (^Reader)(stream_data)
	#partial switch mode {
	case .Read:
		read, read_err := reader_read(r, p)
		n = i64(read)
		if read_err != nil {
			io_err, is_io := read_err.(io.Error)
			err = io_err if is_io else .Unknown
		}
		return
	case .Destroy:
		reader_destroy(r)
		return 0, nil
	case .Query:
		return io.query_utility({.Read, .Destroy, .Query})
	}
	return 0, .Unsupported
}

// Returns the bytes `options.buffer` needs for a `Writer` at a level
writer_buffer_size :: proc "contextless" (level := Level.Default) -> int {
	params := ZSTD_LEVELS[clamp(level, Level.Fastest, Level.Best)]
	return (1 << params.window_log) + BLOCK_SIZE_MAX
}

/*
Sets up a `Writer` that compresses one Zstandard frame to an `io.Writer`

The first block carries the header. Without an input size the header leaves out the
content size. The writer keeps the match tables, a window of history and one input
block. A caller-supplied buffer replaces the window and input block.

*Allocates Using Provided Allocator*

Inputs:
- zw: The writer, cleared first
- w: Where the compressed frame goes, left open
- level: (default: .Default)
- frame_options: The frame's layout (default: {flags = DEFAULT_FRAME_FLAGS})
- input_size: The exact bytes that will be written, or -1 if unknown (default: -1)
- options: Caps working memory and sets the progress callback (default: {}). `buffer` needs
  `writer_buffer_size(level)` bytes. `chunk_size` limits input buffered between progress calls.
- dictionary: Raw content or a formatted dictionary, kept valid until destruction (default: nil)
- allocator: For the state, match tables and window (default: context.allocator)

Returns:
- err: `.Incompatible_Options` if an option is negative, `input_size` below -1 or the buffer too
  small, `.Invalid_Dictionary`, `.Dictionary_Mismatch`, `.Memory_Limit_Exceeded`, an allocation
  error, or `nil`. On error the writer is destroyed.
*/
writer_init :: proc(zw: ^Writer, w: io.Writer, level := Level.Default, frame_options := Frame_Options{flags = DEFAULT_FRAME_FLAGS}, input_size: i64 = -1, options: compress.Options = {}, dictionary: []u8 = nil, allocator := context.allocator) -> (err: Error) {
	zw^ = {options = options, allocator = allocator}
	defer zw.err = err
	defer if err != nil {
		writer_destroy(zw)
	}
	size := writer_buffer_size(level)
	if input_size < -1 || (options.buffer != nil && len(options.buffer) < size) {
		return General_Error.Incompatible_Options
	}
	zstd_check_options(options) or_return
	context.allocator = allocator
	zw.state = new(ZSTD) or_return
	zstd_encoder_init(zw.state, level, frame_options, dictionary) or_return
	limit := compress.memory_limit(options)
	if options.buffer == nil {
		limit -= size
	}
	zstd_allocate_tables(zw.state, max(int), limit) or_return
	zw.head, zw.chain = zw.state.head, zw.state.chain
	if options.buffer == nil {
		zw.window = non_zero_make([]u8, size) or_return
	} else {
		zw.window = options.buffer[:size]
	}
	return writer_reset(zw, w, input_size)
}

/*
Starts another frame, keeping the writer's buffers, level, frame options and dictionary

Clears an earlier error without finishing the previous frame.

Inputs:
- zw: The writer, set up by `writer_init`
- w: Where the new frame goes, left open
- input_size: The exact bytes that will be written, or -1 if unknown (default: -1)

Returns:
- err: `.Incompatible_Options` if the writer isn't set up or `input_size` is below -1, or `nil`
*/
writer_reset :: proc(zw: ^Writer, w: io.Writer, input_size: i64 = -1) -> (err: Error) {
	defer zw.err = err
	if zw.state == nil || input_size < -1 {
		return General_Error.Incompatible_Options
	}
	zw.w          = w
	zw.input_size = input_size
	zw.start      = 0
	zw.filled     = 0
	zw.total      = 0
	zw.flushed    = 0
	zw.finished   = false
	s := zw.state
	s.head, s.chain = zw.head, zw.chain
	if input_size >= 0 && input_size <= i64(max(int)) {
		heads, links := zstd_table_sizes(s, int(input_size))
		s.head, s.chain = zw.head[:heads], zw.chain[:links]
	}
	zstd_reset(s)
	xxhash.XXH64_reset_state(&zw.digest)
	return nil
}

/*
Compresses data into a `Writer`

A full block is held until the next byte, flush or finish determines whether it is last.

Inputs:
- zw: The writer
- p: The data to compress

Returns:
- n: The bytes taken
- err: `.Size_Mismatch` if it goes past the given size, taking nothing, `.Closed` after
  `writer_finish`, the underlying writer's error, `.Canceled`, an earlier error, or `nil`
*/
writer_write :: proc(zw: ^Writer, p: []u8) -> (n: int, err: Error) {
	if zw.err != nil {
		return 0, zw.err
	}
	if zw.finished || zw.state == nil {
		return 0, io.Error.Closed
	}
	defer zw.err = err
	if zw.input_size >= 0 && i64(len(p)) > zw.input_size - zw.total {
		return 0, General_Error.Size_Mismatch
	}
	if i64(len(p)) > max(i64) - zw.total {
		return 0, ZSTD_Error.Input_Too_Large
	}
	for n < len(p) {
		if zw.filled - zw.start == BLOCK_SIZE_MAX {
			zstd_writer_block(zw, false) or_return
		}
		// Start each block with room for the whole block. On wrap the
		// tail supplies the older history. Only an unaligned flush
		// requires moving it, at most once per window.
		keep := len(zw.window) - BLOCK_SIZE_MAX
		if zw.start > keep {
			if zw.start < len(zw.window) {
				copy(zw.window[BLOCK_SIZE_MAX:], zw.window[zw.start - keep:zw.start])
			}
			zw.start, zw.filled = 0, 0
		}
		end := zw.start + BLOCK_SIZE_MAX
		if zw.options.chunk_size > 0 {
			end = zw.filled + min(end - zw.filled, zw.options.chunk_size)
		}
		k := copy(zw.window[zw.filled:end], p[n:])
		zw.filled += k
		zw.total += i64(k)
		n += k
		if zw.filled - zw.start < BLOCK_SIZE_MAX && zw.options.chunk_size > 0 {
			compress.report_progress(zw.options, zw.total, zw.flushed, zw.input_size, -1) or_return
		}
	}
	return
}

// Emits pending input as a non-final block, keeping history for later writes.
// Returns `.Closed` after `writer_finish`, the underlying writer's error, `.Canceled`,
// an earlier error, or `nil`.
writer_flush :: proc(zw: ^Writer) -> (err: Error) {
	if zw.err != nil {
		return zw.err
	}
	if zw.finished || zw.state == nil {
		return io.Error.Closed
	}
	if zw.filled == zw.start {
		return nil
	}
	defer zw.err = err
	return zstd_writer_block(zw, false)
}

/*
Ends the frame, writing its last block and optional checksum

Calling it again does nothing. Use `writer_reset` for another frame or `writer_destroy`
to free the buffers.

Inputs:
- zw: The writer

Returns:
- err: `.Size_Mismatch` if fewer bytes came than the size given, the underlying writer's
  error, `.Canceled`, an earlier error, or `nil`
*/
writer_finish :: proc(zw: ^Writer) -> (err: Error) {
	if zw.err != nil || zw.finished {
		return zw.err
	}
	defer zw.err = err
	if zw.state == nil {
		return io.Error.Closed
	}
	if zw.input_size >= 0 && zw.total != zw.input_size {
		return General_Error.Size_Mismatch
	}
	zstd_writer_block(zw, true) or_return
	zw.finished = true
	return nil
}

// Wraps a `Writer` as an `io.Stream`. Closing it finishes the frame. Errors other than
// `io.Error` read as `.Unknown` and remain available in the writer's `err` field.
writer_to_stream :: proc(zw: ^Writer) -> (s: io.Stream) {
	s.data      = zw
	s.procedure = zstd_writer_stream_proc
	return
}

// Frees the writer's buffers without finishing the frame or closing the underlying writer
writer_destroy :: proc(zw: ^Writer) {
	if zw.state != nil {
		context.allocator = zw.allocator
		if zw.head != nil {
			zw.state.head, zw.state.chain = zw.head, zw.chain
		}
		zstd_free_tables(zw.state)
		free(zw.state)
		if zw.options.buffer == nil {
			delete(zw.window)
		}
	}
	zw^ = {}
}

@(private)
zstd_writer_put :: proc(zw: ^Writer, data: []u8) -> (err: Error) {
	n, write_err := io.write_full(zw.w, data)
	zw.flushed += i64(n)
	if write_err != nil {
		return write_err
	}
	return nil
}

@(private)
zstd_writer_block :: proc(zw: ^Writer, last: bool) -> (err: Error) {
	if zw.flushed == 0 {
		header: [18]u8
		n := zstd_write_header(zw.state, header[:], zw.input_size)
		zstd_writer_put(zw, header[:n]) or_return
	}
	// After wrapping, the original dictionary is out of reach. Use
	// the same prefix matching as for a dictionary until all history
	// is contiguous again. Restore the dictionary for writer_reset.
	dict := zw.state.dictionary.content
	if zw.total > i64(zw.filled) && zw.start < len(zw.window) - BLOCK_SIZE_MAX {
		zw.state.dictionary.content = zw.window[BLOCK_SIZE_MAX + zw.start:]
	}
	block := zstd_encode_block(zw.state, zw.window[:zw.filled], zw.start, last)
	zw.state.dictionary.content = dict
	zstd_writer_put(zw, block) or_return
	if .Content_Checksum in zw.state.flags {
		xxhash.XXH64_update(&zw.digest, zw.window[zw.start:zw.filled])
		if last {
			sum: [4]u8
			zstd_store(sum[:], u64(xxhash.XXH64_digest(&zw.digest)), 4)
			zstd_writer_put(zw, sum[:]) or_return
		}
	}
	zw.start = zw.filled
	return compress.report_progress(zw.options, zw.total, zw.flushed, zw.input_size, -1)
}

@(private)
zstd_writer_stream_proc :: proc(stream_data: rawptr, mode: io.Stream_Mode, p: []byte, offset: i64, whence: io.Seek_From) -> (n: i64, err: io.Error) {
	zw := (^Writer)(stream_data)
	result: Error
	#partial switch mode {
	case .Write:
		written: int
		written, result = writer_write(zw, p)
		n = i64(written)
	case .Flush:
		result = writer_flush(zw)
	case .Close:
		result = writer_finish(zw)
	case .Destroy:
		writer_destroy(zw)
	case .Query:
		return io.query_utility({.Write, .Flush, .Close, .Destroy, .Query})
	case:
		return 0, .Unsupported
	}
	if result != nil {
		io_err, is_io := result.(io.Error)
		err = io_err if is_io else .Unknown
	}
	return
}
