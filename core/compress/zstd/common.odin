// A decoder for the Zstandard compression format (RFC 8878)
//
// Reads concatenated frames, skips skippable frames and verifies content checksums.
// Frames that require an external dictionary aren't supported.
//
// Use `decompress` for a byte slice or a dynamic array, `decompress_to_writer` for
// an `io.Writer`, or `reader_init` to decode as you read.
//
// Example
//     import "core:compress/zstd"
//
//     unpack :: proc(input: []u8) -> (output: [dynamic]u8, err: zstd.Error) {
//         err = zstd.decompress(&output, input)
//         return // The caller deletes output, also on error.
//     }
package compress_zstd

import "base:runtime"
import "core:compress"
import "core:hash/xxhash"
import "core:io"

/*
	Made available under Odin's license.

	Adapted from the pure Odin decoder in `tools/zstd`.

	Format: Zstandard Compression and the application/zstd Media Type, RFC 8878,
	        by Yann Collet and Murray Kucherawy
	        https://www.rfc-editor.org/rfc/rfc8878
*/

// The `core:compress` error types this package returns
Error         :: compress.Error
General_Error :: compress.General_Error
ZSTD_Error    :: compress.ZSTD_Error

// The magic numbers that start a Zstandard frame and the 16 kinds of skippable frame
FRAME_MAGIC         :: u32(0xFD2FB528)
SKIPPABLE_MAGIC_MIN :: u32(0x184D2A50)
SKIPPABLE_MAGIC_MAX :: u32(0x184D2A5F)

// The most bytes a block can hold or produce
BLOCK_SIZE_MAX :: 128 * 1024
#assert(BLOCK_SIZE_MAX / 4 == compress.ZSTD_EXPANSION_MAX)

// A streaming decoder of Zstandard frames, set up by `reader_init`
Reader :: struct {
	z:         ^compress.Context,
	options:   compress.Options,
	allocator: runtime.Allocator,
	frame:     Frame,
	digest:    xxhash.XXH64_state,
	scratch:   [dynamic]u8, // A compressed block spanning more than one input window
	literals:  []u8,        // RLE or Huffman literals awaiting their sequences
	storage:   [dynamic]u8, // History and output when the reader owns the window
	window:    []u8,
	written:   int,         // End of the decoded bytes in window
	flushed:   int,         // First byte still to deliver
	consumed:  i64,
	total:     i64,
	total_in:  i64,
	expected:  i64,
	limit:     i64,
	streaming: bool,
	in_frame:  bool,
	done:      bool,
	err:       Error,
}

// A frame's history, repeat offsets and entropy tables survive block boundaries.
@(private)
Frame :: struct {
	start:       i64,
	end:         i64,  // Absolute output position, or -1 for an unknown content size
	window_size: u64,
	block_max:   int,
	checksum:    bool,
	dst:         []u8, // History followed by room for this block
	pos:         int,
	offsets:     [3]u64,
	huffman:     Huffman_Table,
	ll, of, ml:  FSE_Table,
}

@(private)
input_ended :: proc "contextless" (err: io.Error) -> bool {
	return err == .EOF || err == .Unexpected_EOF || err == .Short_Buffer
}

@(private)
input_error :: proc "contextless" (err: io.Error) -> Error {
	if input_ended(err) {
		return General_Error.Stream_Too_Short
	}
	return err
}
