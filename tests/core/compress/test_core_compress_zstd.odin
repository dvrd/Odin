package test_core_compress

import "core:compress"
import "core:compress/zstd"
import "core:slice"
import "core:testing"

// Reference frames. The number at the end of each name is the compression level.
ZSTD_VECTOR_EMPTY_1    :: #load("zstd_vector_empty_1.zst")
ZSTD_VECTOR_BYTE_3     :: #load("zstd_vector_byte_3.zst")
ZSTD_VECTOR_RUN_9      :: #load("zstd_vector_run_9.zst")
ZSTD_VECTOR_TEXT_19    :: #load("zstd_vector_text_19.zst")
ZSTD_VECTOR_RANDOM_1   :: #load("zstd_vector_random_1.zst")
ZSTD_VECTOR_REPEAT_3   :: #load("zstd_vector_repeat_3.zst")
ZSTD_VECTOR_RLE_19     :: #load("zstd_vector_rle_19.zst")
ZSTD_VECTOR_DIGITS_3   :: #load("zstd_vector_digits_3.zst")
ZSTD_VECTOR_TREELESS_3 :: #load("zstd_vector_treeless_3.zst")
ZSTD_VECTOR_MIXED_19   :: #load("zstd_vector_mixed_19.zst")
ZSTD_VECTOR_INDEXED_9  :: #load("zstd_vector_indexed_9.zst")
ZSTD_VECTOR_PAGE_3     :: #load("zstd_vector_page_3.zst")

ZSTD_PAGE_ROWS :: 12_000

zstd_tsv_page :: proc() -> []u8 {
	rows := [?]string{
		"00\tCaracas\t10.492\t-66.854\tshop\t4.75\n",
		"00\tMérida\t8.594\t-71.147\tcafe\t8.10\n",
		"00\tMaracay\t10.245\t-67.596\thotel\t\n",
	}
	size := len(rows[0]) + len(rows[1]) + len(rows[2])
	data := make([]u8, size * (ZSTD_PAGE_ROWS / 3))
	pos := 0
	for i in 0..<ZSTD_PAGE_ROWS {
		row := rows[i % len(rows)]
		n := copy(data[pos:], transmute([]u8)row)
		data[pos] = '0' + u8(i / 10 % 10)
		data[pos + 1] = '0' + u8(i % 10)
		pos += n
	}
	assert(pos == len(data))
	return data
}

zstd_check_frame :: proc(t: ^testing.T, packed: []u8, expected: string, loc := #caller_location) {
	output: [dynamic]u8
	defer delete(output)
	testing.expect_value(t, zstd.decompress(&output, packed), nil, loc = loc)
	testing.expectf(t, string(output[:]) == expected, "output differs (%v vs %v bytes)", len(output), len(expected), loc = loc)

	guard := make([]u8, len(expected) + 18)
	defer delete(guard)
	for extra in ([2]int{0, 16}) {
		slice.fill(guard, 0xDA)
		n, err := zstd.decompress(guard[1:1 + len(expected) + extra], packed)
		testing.expect_value(t, err, nil)
		testing.expect_value(t, n, len(expected))
		testing.expect(t, string(guard[1:1 + n]) == expected)
		testing.expect(t, guard[0] == 0xDA)
		for b in guard[1 + n:] {
			testing.expect(t, b == 0xDA)
		}
	}
	if len(expected) > 0 {
		_, err := zstd.decompress(guard[:len(expected) - 1], packed)
		testing.expect_value(t, err, compress.Error(compress.General_Error.Output_Too_Short))
	}
}

@(test)
zstd_reference_frames :: proc(t: ^testing.T) {
	zstd_check_frame(t, ZSTD_VECTOR_EMPTY_1, "")
	zstd_check_frame(t, ZSTD_VECTOR_BYTE_3, "Z")
	page := zstd_tsv_page()
	defer delete(page)
	zstd_check_frame(t, ZSTD_VECTOR_PAGE_3, string(page))

	data := make([]u8, 520_077)
	defer delete(data)
	slice.fill(data, 'a')
	zstd_check_frame(t, ZSTD_VECTOR_RUN_9, string(data[:1024]))
	zstd_check_frame(t, ZSTD_VECTOR_RLE_19, string(data))
	for &b, i in data[:393_291] {
		b = u8((i % 37) * 7)
	}
	zstd_check_frame(t, ZSTD_VECTOR_REPEAT_3, string(data[:393_291]))
}

@(test)
zstd_reference_literals_and_sequences :: proc(t: ^testing.T) {
	phrase := "Orchid Street\tCaracas\t12.50\t2026-12-19\n"
	random: [48]u8
	digits: [113]u8
	mixed: [1536]u8
	indexed: [4096]u8
	text: [768]u8
	x := u32(0x12345678)
	for &b, i in indexed {
		x ~= x << 13
		x ~= x >> 17
		x ~= x << 5
		c := phrase[i % len(phrase)]
		b = u8(i / 37) if i % 37 == 0 else c
		if i < len(text) {
			text[i] = c
		}
		if i < len(random) {
			random[i] = u8(x)
		}
		if i < len(digits) {
			digits[i] = '0' + u8(x % 8)
		}
		if i < len(mixed) {
			mixed[i] = u8(x % 16) if i % 4 == 0 else c
		}
	}
	zstd_check_frame(t, ZSTD_VECTOR_TEXT_19, string(text[:]))
	zstd_check_frame(t, ZSTD_VECTOR_RANDOM_1, string(random[:]))
	zstd_check_frame(t, ZSTD_VECTOR_DIGITS_3, string(digits[:]))
	zstd_check_frame(t, ZSTD_VECTOR_TREELESS_3, string(mixed[:]))
	zstd_check_frame(t, ZSTD_VECTOR_MIXED_19, string(mixed[:]))
	zstd_check_frame(t, ZSTD_VECTOR_INDEXED_9, string(indexed[:]))
}

zstd_expect_error :: proc(t: ^testing.T, src: []u8, expected: compress.Error, loc := #caller_location) {
	dst: [4096]u8
	n, err := zstd.decompress(dst[:], src)
	testing.expect_value(t, err, expected, loc = loc)
	testing.expect(t, n >= 0 && n <= len(dst))
	output: [dynamic]byte
	defer delete(output)
	err = zstd.decompress(&output, src, options = {max_output_size = len(dst)})
	testing.expect_value(t, err, expected, loc = loc)
}

@(test)
zstd_frame_headers :: proc(t: ^testing.T) {
	wide := [?]u8{
		0x28, 0xb5, 0x2f, 0xfd, 0xf3, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 'Z',
	}
	zstd_check_frame(t, wide[:], "Z")
	window := [?]u8{0x28, 0xb5, 0x2f, 0xfd, 0x80, 255, 1, 0, 0, 0, 9, 0, 0, 'Z'}
	zstd_check_frame(t, window[:], "Z")
	medium := [?]u8{0x28, 0xb5, 0x2f, 0xfd, 0x40, 0, 0, 0, 3, 8, 0, 'a'}
	run: [256]u8
	slice.fill(run[:], 'a')
	zstd_check_frame(t, medium[:], string(run[:]))
	for flag in u8(1)..=3 {
		dict := [?]u8{0x28, 0xb5, 0x2f, 0xfd, 0x20 | flag, 9, 0, 0, 0, 1, 9, 0, 0, 'Z'}
		zstd_expect_error(t, dict[:], zstd.ZSTD_Error.Dictionary_Required)
	}
}

@(test)
zstd_concatenation :: proc(t: ^testing.T) {
	skip := [?]u8{0x50, 0x2a, 0x4d, 0x18, 3, 0, 0, 0, 7, 8, 9}
	stream := make([]u8, len(ZSTD_VECTOR_RUN_9) + len(skip) + len(ZSTD_VECTOR_EMPTY_1) + len(ZSTD_VECTOR_BYTE_3))
	defer delete(stream)
	expected: [1025]u8
	slice.fill(expected[:], 'a')
	expected[0] = 'Z'
	for tag in u8(0)..<16 {
		skip[0] = 0x50 | tag
		zstd_check_frame(t, skip[:], "")
		n := copy(stream[:], ZSTD_VECTOR_BYTE_3)
		n += copy(stream[n:], skip[:])
		n += copy(stream[n:], ZSTD_VECTOR_EMPTY_1)
		n += copy(stream[n:], ZSTD_VECTOR_RUN_9)
		assert(n == len(stream))
		zstd_check_frame(t, stream[:], string(expected[:]))
	}
	for i in 0..<len(skip) {
		zstd_expect_error(t, skip[:i], compress.General_Error.Stream_Too_Short)
	}
	skip[7] = 255
	zstd_expect_error(t, skip[:], compress.General_Error.Stream_Too_Short)
}

@(test)
zstd_direct_weights_and_treeless :: proc(t: ^testing.T) {
	frame := [?]u8{
		0x28, 0xb5, 0x2f, 0xfd, 0, 0,
		0x44, 0, 0, 0x82, 0, 1, 0x80, 0x10, 0x65, 1, 0,
		8, 0, 0, '@',
		0x75, 0, 0, 0x67, 0x80, 2, 1, 0, 1, 0, 1, 0, 5, 6, 7, 1, 0,
	}
	plain := [?]u8{0, 1, 1, 0, 0, 1, 0, 1, '@', 0, 1, 1, 0, 1, 1}
	zstd_check_frame(t, frame[:], string(plain[:]))
	separate: [len(frame) + 6]u8
	copy(separate[:21], frame[:21])
	separate[17] |= 1
	copy(separate[21:27], frame[:6])
	copy(separate[27:], frame[21:])
	zstd_expect_error(t, separate[:], zstd.ZSTD_Error.Corrupt_Data)
	frame[13] = 0x20
	zstd_expect_error(t, frame[:], zstd.ZSTD_Error.Corrupt_Data)
	frame[13] = 0x10
	frame[24] = 0x57
	zstd_expect_error(t, frame[:], zstd.ZSTD_Error.Corrupt_Data)
}

@(test)
zstd_rle_and_repeated_tables :: proc(t: ^testing.T) {
	frame := [?]u8{
		0x28, 0xb5, 0x2f, 0xfd, 0, 0,
		0x4c, 0, 0, 0x10, 'a', 'b', 1, 0x54, 2, 2, 3, 5,
		0x1c, 0, 0, 0x21, '!', 0,
		0x12, 0, 0, '?',
		0x35, 0, 0, 0x10, 'x', 'y', 1, 0xfc, 5,
	}
	zstd_check_frame(t, frame[:], "abababab!!!!??xyxyxyxy")
	frame[13] = 0xfc
	zstd_expect_error(t, frame[:], zstd.ZSTD_Error.Corrupt_Data)
}

@(test)
zstd_repeat_offsets_without_literals :: proc(t: ^testing.T) {
	frame := [?]u8{
		0x28, 0xb5, 0x2f, 0xfd, 0, 0,
		0x40, 0, 0, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h',
		0x3c, 0, 0, 0, 1, 0x54, 0, 0, 0, 1,
		0x2c, 0, 0, 0, 1, 0xdc, 1, 3,
		0x25, 0, 0, 0, 1, 0xfc, 2,
	}
	zstd_check_frame(t, frame[:], "abcdefghefg" + "efg" + "ggg")
}

@(test)
zstd_maximum_window_distance :: proc(t: ^testing.T) {
	frame := [?]u8{
		0x28, 0xb5, 0x2f, 0xfd, 0, 0,
		2, 0x20, 0, 'b', 8, 0, 0, 'a',
		0x45, 0, 0, 0, 1, 0x54, 0, 10, 0, 3, 4,
	}
	expected: [1028]u8
	slice.fill(expected[:], 'b')
	expected[1024] = 'a'
	zstd_check_frame(t, frame[:], string(expected[:]))
	frame[len(frame) - 2] = 4
	zstd_expect_error(t, frame[:], zstd.ZSTD_Error.Invalid_Offset)
	frame[5] = 1
	zstd_check_frame(t, frame[:], string(expected[:]))
}

@(test)
zstd_three_byte_sequence_count :: proc(t: ^testing.T) {
	frame := [?]u8{
		0x28, 0xb5, 0x2f, 0xfd, 0, 0x38, 0x22, 0, 0, 'a',
		0x4d, 0, 0, 0, 255, 0, 0, 0x54, 0, 0, 0, 1,
	}
	expected := make([]u8, 4 + 3 * 0x7f00)
	defer delete(expected)
	slice.fill(expected, 'a')
	zstd_check_frame(t, frame[:], string(expected))
}

@(test)
zstd_repeat_compressed_tables :: proc(t: ^testing.T) {
	frame := [?]u8{
		0x28, 0xb5, 0x2f, 0xfd, 0, 0,
		0x64, 0, 0, 8, 'A', 1, 0xa8, 0x10, 0x3f, 0x10, 0x3f, 0x10, 0x3f, 0, 0x8c,
		0x35, 0, 0, 8, 'B', 1, 0xfc, 0, 0x8c,
	}
	zstd_check_frame(t, frame[:], "AAAABBBB")
	frame[6] |= 1
	separate: [len(frame) + 6]u8
	copy(separate[:21], frame[:21])
	copy(separate[21:27], frame[:6])
	copy(separate[27:], frame[21:])
	zstd_expect_error(t, separate[:], zstd.ZSTD_Error.Corrupt_Data)
}

@(test)
zstd_cross_block_history :: proc(t: ^testing.T) {
	frame := [?]u8{
		0x28, 0xb5, 0x2f, 0xfd, 0, 0,
		0x4c, 0, 0, 0x10, 'a', 'b', 1, 0x54, 2, 2, 3, 5,
		0x20, 0, 0, 'W', 'X', 'Y', 'Z',
		0x3d, 0, 0, 8, 'Q', 1, 0x5c, 1, 0, 1,
	}
	zstd_check_frame(t, frame[:], "ababababWXYZQZQZQZQ")
	separate := [?]u8{
		0x28, 0xb5, 0x2f, 0xfd, 0, 0, 0x21, 0, 0, 'W', 'X', 'Y', 'Z',
		0x28, 0xb5, 0x2f, 0xfd, 0, 0, 0x3d, 0, 0, 0, 1, 0x54, 0, 0, 0, 1,
	}
	zstd_expect_error(t, separate[:], zstd.ZSTD_Error.Invalid_Offset)
}

@(test)
zstd_four_stream_boundaries :: proc(t: ^testing.T) {
	frame := [?]u8{
		0x28, 0xb5, 0x2f, 0xfd, 0, 0, 0x85, 0, 0,
		0x86, 0, 3, 128, 16, 1, 0, 1, 0, 1, 0, 5, 6, 7, 4, 0,
	}
	plain := [?]u8{0, 1, 1, 0, 1, 1, 0, 0}
	zstd_check_frame(t, frame[:], string(plain[:]))
	for i in 20..<24 {
		damaged := frame
		damaged[i] = 0
		zstd_expect_error(t, damaged[:], zstd.ZSTD_Error.Corrupt_Data)
		damaged[i] = 8
		zstd_expect_error(t, damaged[:], zstd.ZSTD_Error.Corrupt_Data)
	}
	for i in 0..<3 {
		damaged := frame
		damaged[14 + 2 * i] = 0
		zstd_expect_error(t, damaged[:], zstd.ZSTD_Error.Corrupt_Data)
		damaged[14 + 2 * i] = 0xff
		zstd_expect_error(t, damaged[:], zstd.ZSTD_Error.Corrupt_Data)
	}
}

@(test)
zstd_every_truncation :: proc(t: ^testing.T) {
	frames := [?][]u8{
		ZSTD_VECTOR_EMPTY_1, ZSTD_VECTOR_BYTE_3, ZSTD_VECTOR_RUN_9, ZSTD_VECTOR_TEXT_19, ZSTD_VECTOR_RANDOM_1, ZSTD_VECTOR_REPEAT_3,
		ZSTD_VECTOR_RLE_19, ZSTD_VECTOR_DIGITS_3, ZSTD_VECTOR_TREELESS_3, ZSTD_VECTOR_MIXED_19, ZSTD_VECTOR_INDEXED_9, ZSTD_VECTOR_PAGE_3,
	}
	guard := make([]u8, 520_079)
	defer delete(guard)
	guard[0], guard[len(guard) - 1] = 17, 29
	for frame in frames {
		for i in 0..<len(frame) {
			n, err := zstd.decompress(guard[1:len(guard) - 1], frame[:i])
			testing.expect_value(t, err, compress.Error(compress.General_Error.Stream_Too_Short))
			testing.expect(t, n >= 0 && n <= len(guard) - 2)
			testing.expect(t, guard[0] == 17 && guard[len(guard) - 1] == 29)
		}
	}
}

@(test)
zstd_single_bit_flips :: proc(t: ^testing.T) {
	frames := [?][]u8{
		ZSTD_VECTOR_EMPTY_1, ZSTD_VECTOR_BYTE_3, ZSTD_VECTOR_RUN_9, ZSTD_VECTOR_TEXT_19, ZSTD_VECTOR_RANDOM_1,
		ZSTD_VECTOR_DIGITS_3, ZSTD_VECTOR_TREELESS_3, ZSTD_VECTOR_MIXED_19, ZSTD_VECTOR_INDEXED_9,
	}
	guard: [4098]u8
	original: [4096]u8
	guard[0], guard[4097] = 17, 29
	dst := guard[1:4097]
	for frame in frames {
		plain_size, original_err := zstd.decompress(original[:], frame)
		testing.expect_value(t, original_err, nil)
		input := make([]u8, len(frame))
		defer delete(input)
		copy(input, frame)
		for &b in input {
			for bit in u8(0)..<8 {
				b ~= 1 << bit
				n, err := zstd.decompress(dst, input)
				testing.expect(t, n >= 0 && n <= len(dst))
				testing.expect(t, guard[0] == 17 && guard[4097] == 29)
				if err == nil && frame[4] & 4 != 0 {
					testing.expect(t, string(dst[:n]) == string(original[:plain_size]))
				}
				b ~= 1 << bit
			}
		}
	}
}

@(test)
zstd_bad_headers_and_sizes :: proc(t: ^testing.T) {
	frame := slice.clone(ZSTD_VECTOR_BYTE_3)
	defer delete(frame)
	frame[5] = 0
	zstd_expect_error(t, frame[:], compress.General_Error.Size_Mismatch)
	frame[5] = 2
	zstd_expect_error(t, frame[:], compress.General_Error.Size_Mismatch)
	frame[4] |= 8
	zstd_expect_error(t, frame[:], zstd.ZSTD_Error.Reserved_Bit_Set)
	copy(frame, ZSTD_VECTOR_BYTE_3)
	frame[0] = 0
	zstd_expect_error(t, frame[:], zstd.ZSTD_Error.Invalid_Magic)
	copy(frame, ZSTD_VECTOR_BYTE_3)
	frame[6] |= 6
	zstd_expect_error(t, frame[:], zstd.ZSTD_Error.Invalid_Block_Type)
	huge := [?]u8{0x28, 0xb5, 0x2f, 0xfd, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0x80}
	zstd_expect_error(t, huge[:], compress.General_Error.Output_Too_Short)
	oversized := [?]u8{0x28, 0xb5, 0x2f, 0xfd, 0, 0, 11, 32, 0, 'a'}
	zstd_expect_error(t, oversized[:], zstd.ZSTD_Error.Block_Too_Large)
	expanded := [?]u8{0x28, 0xb5, 0x2f, 0xfd, 0, 0, 37, 0, 0, 0x15, 0x40, 'a', 0}
	zstd_expect_error(t, expanded[:], zstd.ZSTD_Error.Block_Too_Large)
	bad_hash := slice.clone(ZSTD_VECTOR_RUN_9)
	defer delete(bad_hash)
	bad_hash[len(bad_hash) - 1] ~= 1
	zstd_expect_error(t, bad_hash[:], zstd.ZSTD_Error.Content_Checksum_Failed)
}

@(test)
zstd_bad_entropy_data :: proc(t: ^testing.T) {
	bad_blocks := [?][]u8{
		{0, 0, 1},
		{0, 1, 0xfc, 1},
		{0, 1, 0x55, 0, 0, 0, 1},
		{0, 1, 0x54, 36, 0, 0, 1},
		{0, 1, 0x54, 0, 64, 0, 1},
		{0, 1, 0x54, 0, 0, 53, 1},
		{0, 1, 0x54, 0, 1, 0, 3},
		{0, 1, 0x54, 0, 0, 0, 1},
		{0, 1, 0x54, 1, 0, 0, 1},
		{0, 1, 0x80, 0x1f, 0, 0, 1},
		{8, 'a', 1, 0x54, 1, 0, 0, 0},
		{8, 'a', 1, 0x54, 1, 0, 0, 2},
		{0x13, 0x40, 0, 3, 0},
		{0x12, 0xc0, 0, 128, 0xf0, 3, 0},
		{0x12, 0xc0, 0, 128, 0, 3, 0},
		{0x12, 0xc0, 0, 128, 16, 1, 0},
		{0x12, 0xc0, 0, 128, 16, 4, 0},
	}
	for block, i in bad_blocks {
		frame := [32]u8{0 = 0x28, 1 = 0xb5, 2 = 0x2f, 3 = 0xfd}
		frame[6] = u8(len(block) << 3) | 5
		copy(frame[9:], block)
		expected := zstd.ZSTD_Error.Invalid_Offset if i == 6 || i == 7 else zstd.ZSTD_Error.Corrupt_Data
		zstd_expect_error(t, frame[:9 + len(block)], expected)
	}
}

@(test)
zstd_content_checksum :: proc(t: ^testing.T) {
	damaged := slice.clone(ZSTD_VECTOR_RUN_9)
	defer delete(damaged)
	for bit in 0..<32 {
		copy(damaged, ZSTD_VECTOR_RUN_9)
		damaged[len(ZSTD_VECTOR_RUN_9) - 4 + bit / 8] ~= 1 << uint(bit % 8)
		zstd_expect_error(t, damaged[:], zstd.ZSTD_Error.Content_Checksum_Failed)
	}
	copy(damaged, ZSTD_VECTOR_RUN_9)
	damaged[11] = 'x'
	zstd_expect_error(t, damaged[:], zstd.ZSTD_Error.Content_Checksum_Failed)
	damaged[4] &~= 4
	expected: [1024]u8
	slice.fill(expected[:], 'a')
	expected[0] = 'x'
	zstd_check_frame(t, damaged[:len(damaged) - 4], string(expected[:]))
}
