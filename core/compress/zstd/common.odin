// An implementation of the Zstandard compression format (RFC 8878)
//
// Reads and writes frames with optional content checksums and raw or formatted
// dictionaries. Concatenated frames decode as one. Skippable frames are skipped.
//
// Use `compress` and `decompress` for slices or dynamic arrays. Use `writer_init`
// to compress as you write, `reader_init` to decompress as you read, or
// `decompress_to_writer` to decode directly to an `io.Writer`.
//
// A dictionary beginning with the Zstandard dictionary magic must be formatted.
// Other dictionaries supply raw history. Raw dictionaries have no ID, so using
// the wrong one can silently give incorrect data in a frame without a checksum.
// A reader or writer borrows the same dictionary for every frame.
//
// A positive `options.max_memory` also limits the window advertised by each
// incoming frame. With zero, the decoder grows history as needed up to the
// shared memory limit. The slice decoder uses the caller's output as history.
//
// Example
//     import "core:compress/zstd"
//
//     round_trip :: proc(input: []u8) -> (output: [dynamic]u8, err: zstd.Error) {
//         packed: [dynamic]u8
//         defer delete(packed)
//         zstd.compress(&packed, input) or_return
//         err = zstd.decompress(&output, packed[:])
//         return // The caller deletes output, also on error.
//     }
package compress_zstd

import "base:runtime"
import "core:compress"
import "core:hash/xxhash"
import "core:io"

/*
	Made available under Odin's license.

	List of contributors:
		Dan Castrillo: Initial decoder and integration.

	Format: Zstandard Compression and the application/zstd Media Type, RFC 8878,
	        by Yann Collet and Murray Kucherawy
	        https://www.rfc-editor.org/rfc/rfc8878
*/

// The `core:compress` error types this package returns
Error         :: compress.Error
General_Error :: compress.General_Error
ZSTD_Error    :: compress.ZSTD_Error

// Compression levels, clamped to the range 1 to 9. The strategies follow
// Zstandard's large-input presets: 1 and 2 fast, 3 and 4 double-fast,
// 5 greedy, 6 and 7 lazy, 8 and 9 lazy2. The latter three strategies
// search chains with zero, one and two bytes of lookahead respectively.
Level :: enum i32 {
	Level_1 = 1,
	Level_2 = 2,
	Level_3 = 3,
	Level_4 = 4,
	Level_5 = 5,
	Level_6 = 6,
	Level_7 = 7,
	Level_8 = 8,
	Level_9 = 9,
	Fastest = Level_1,
	Default = Level_3,
	Best    = Level_9,
}

// Optional fields of a frame
Frame_Flag :: enum u8 {
	Content_Checksum, // Append the low 32 bits of the content's xxHash-64
	Content_Size,     // Record the uncompressed size when known
}

// The features a frame has
Frame_Flags :: bit_set[Frame_Flag; u8]

// The flags frames get by default
DEFAULT_FRAME_FLAGS :: Frame_Flags{.Content_Checksum, .Content_Size}

// How to lay out a frame
Frame_Options :: struct {
	flags:         Frame_Flags,
	dictionary_id: Maybe(u32), // Omit if zero, otherwise match the formatted dictionary's ID. Nil uses its ID.
}

// Reusable frame compression state, about 276 KiB. The match tables and
// sequences are allocated separately for the chosen level and input size.
ZSTD :: struct {
	block:      [3 + BLOCK_SIZE_MAX]u8,
	dictionary: ZSTD_Dictionary,
	params:     ZSTD_Level_Parameters,
	flags:      Frame_Flags,
	id:         u32,
	literals:   [BLOCK_SIZE_MAX]u8,
	sequences:  []ZSTD_Sequence,
	head:       []u32,
	chain:      []u32,
	position:   u32,
	offsets:    [3]u64,
	predefined: [3]ZSTD_FSE_Encoder,
	previous:   [3]ZSTD_FSE_Encoder,
	repeat:     bool,
	huffman:    ZSTD_Huffman_Encoder,
}

@(private)
ZSTD_Level_Parameters :: struct {
	window_log: u8,
	hash_log:   u8,
	chain_log:  u8,
	depth:      int,
	skip_log:   u8, // Log2 of the unmatched bytes per stride increment
	match_cost: bool,
	strategy:   ZSTD_Strategy,
}

@(private)
ZSTD_Strategy :: enum u8 {
	Fast,
	Double_Fast,
	Greedy,
	Lazy,
	Lazy2,
}

// Window sizes are in bytes. Hash and chain sizes count u32 entries.
// Double-fast uses the chain storage for its second hash table.
@(private, rodata)
ZSTD_LEVELS := [Level]ZSTD_Level_Parameters{
	.Level_1 = {19, 14,  0,  1, 5, false, .Fast},
	.Level_2 = {20, 16,  0,  1, 7, false, .Fast},
	.Level_3 = {21, 17, 16,  2, 6, false, .Double_Fast},
	.Level_4 = {21, 18, 18,  2, 7, false, .Double_Fast},
	.Level_5 = {21, 19, 18,  8, 7, false, .Greedy},
	.Level_6 = {21, 19, 18,  8, 7, false, .Lazy},
	.Level_7 = {21, 20, 19, 16, 8, false, .Lazy},
	.Level_8 = {21, 20, 19, 16, 8, false, .Lazy2},
	.Level_9 = {22, 21, 20, 16, 9, true,  .Lazy2},
}

// The magic numbers that start a Zstandard frame and the 16 kinds of skippable frame
FRAME_MAGIC         :: u32(0xFD2FB528)
SKIPPABLE_MAGIC_MIN :: u32(0x184D2A50)
SKIPPABLE_MAGIC_MAX :: u32(0x184D2A5F)

// The most bytes a block can hold or produce
BLOCK_SIZE_MAX :: 128 * 1024
#assert(BLOCK_SIZE_MAX / 4 == compress.ZSTD_EXPANSION_MAX)

// A streaming encoder of one Zstandard frame to an `io.Writer`, set up by `writer_init`
Writer :: struct {
	w:           io.Writer,
	state:       ^ZSTD,
	head, chain: []u32,
	window:      []u8,
	start:       int,
	filled:      int,
	input_size:  i64,
	total:       i64,
	flushed:     i64,
	digest:      xxhash.XXH64_state,
	options:     compress.Options,
	allocator:   runtime.Allocator,
	finished:    bool,
	err:         Error,
}

// A streaming decoder of Zstandard frames, set up by `reader_init`
Reader :: struct {
	z:          ^compress.Context,
	options:    compress.Options,
	allocator:  runtime.Allocator,
	frame:      ZSTD_Frame,
	dictionary: ZSTD_Dictionary,
	digest:     xxhash.XXH64_state,
	scratch:    [dynamic]u8, // A compressed block spanning more than one input window
	literals:   []u8,        // RLE or Huffman literals awaiting their sequences
	storage:    [dynamic]u8, // History and output when the reader owns the window
	window:     []u8,
	written:    int,         // End of the decoded bytes in window
	flushed:    int,         // First byte still to deliver
	consumed:   i64,
	total:      i64,
	total_in:   i64,
	expected:   i64,
	limit:      i64,
	streaming:  bool,
	in_frame:   bool,
	done:       bool,
	err:        Error,
}

// A frame's history, repeat offsets and entropy tables survive block boundaries.
@(private)
ZSTD_Frame :: struct {
	start:       i64,
	end:         i64,  // Absolute output position, or -1 for an unknown content size
	window_size: u64,
	block_max:   int,
	checksum:    bool,
	dictionary:  []u8,
	dst:         []u8, // History followed by room for this block
	pos:         int,
	offsets:     [3]u64,
	huffman:     ZSTD_Huffman_Table,
	ll, of, ml:  ZSTD_FSE_Table,
}

@(private)
zstd_input_ended :: proc "contextless" (err: io.Error) -> bool {
	return err == .EOF || err == .Unexpected_EOF || err == .Short_Buffer
}

@(private)
zstd_input_error :: proc "contextless" (err: io.Error) -> Error {
	if zstd_input_ended(err) {
		return General_Error.Stream_Too_Short
	}
	return err
}
