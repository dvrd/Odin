package compress_zstd

import "core:compress"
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
	r: Reader
	defer reader_destroy(&r)
	reader_init(&r, z, expected_output_size, options, allocator) or_return
	reported := i64(0)
	for !r.done {
		block_err := next_block(&r)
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
				reader_progress(&r) or_return
				reported = r.consumed
			}
		}
		if block_err != nil {
			return block_err
		}
	}
	if r.consumed > reported {
		return reader_progress(&r)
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
  `buffer` can supply the history and output window. `max_memory` caps allocated buffers.
  `chunk_size` limits how much is delivered per read or write.
- allocator: For buffers allocated as blocks need them (default: context.allocator)

Returns:
- err: `.Incompatible_Options` if an option is negative, `.Output_Too_Short` if the expected
  size exceeds the output limit, or `nil`
*/
reader_init :: proc(r: ^Reader, z: ^compress.Context, expected_output_size := -1, options: compress.Options = {}, allocator := context.allocator) -> (err: Error) {
	err      = decoder_init(r, z, expected_output_size, options, allocator, true)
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
			r.err = next_block(r)
		}
	}
	if (n > 0 || (r.done && !was_done)) && r.err == nil {
		if r.err = reader_progress(r); r.err != nil {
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
	s.procedure = reader_stream_proc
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
reader_progress :: proc(r: ^Reader) -> (err: Error) {
	return compress.report_progress(r.options, r.consumed, r.total - i64(r.written - r.flushed), r.total_in, r.expected)
}

// Called only after the previous block has been delivered. Grow with the data actually
// decoded, since the window advertised in the frame header can be much larger than the file.
@(private)
stream_room :: proc(r: ^Reader, keep, need: int, room: i64) -> (err: Error) {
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
reader_stream_proc :: proc(stream_data: rawptr, mode: io.Stream_Mode, p: []byte, offset: i64, whence: io.Seek_From) -> (n: i64, err: io.Error) {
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
