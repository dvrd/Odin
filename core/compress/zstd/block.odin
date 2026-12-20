package compress_zstd

import "core:compress"
import "core:slice"

// The entire block has already been read. Running out of bytes here means a corrupt
// section length or bitstream, even when more blocks follow.
@(private)
zstd_take :: proc(input: ^[]u8, size: u64) -> (data: []u8, err: Error) {
	if size > u64(len(input^)) {
		return nil, ZSTD_Error.Corrupt_Data
	}
	data   = input^[:size]
	input^ = input^[size:]
	return data, nil
}

@(private)
zstd_read_le :: proc(input: ^[]u8, width: u8) -> (value: u64, err: Error) {
	assert(width <= 8)
	data := zstd_take(input, u64(width)) or_return
	for b, i in data {
		value |= u64(b) << (8 * u32(i))
	}
	return value, nil
}

// Raw literals are borrowed from the input. For the other kinds, reuse the largest
// literals section so far. The slice decoder supplies a full block on its stack.
@(private)
zstd_literal_buffer :: proc(r: ^Reader, size: int) -> (data: []u8, err: Error) {
	if size > r.frame.block_max {
		return nil, ZSTD_Error.Block_Too_Large
	}
	if size > len(r.literals) {
		if size > compress.memory_limit(r.options) - cap(r.storage) - cap(r.scratch) {
			return nil, General_Error.Memory_Limit_Exceeded
		}
		delete(r.literals, r.allocator)
		r.literals = nil
		r.literals = non_zero_make([]u8, size, r.allocator) or_return
	}
	return r.literals[:size], nil
}

@(private)
zstd_read_literals :: proc(r: ^Reader, input: ^[]u8) -> (literals: []u8, err: Error) {
	if len(input^) == 0 {
		return nil, ZSTD_Error.Corrupt_Data
	}
	kind   := input^[0] & 3
	format := (input^[0] >> 2) & 3
	if kind < 2 {
		// Raw and RLE headers store just the regenerated size.
		widths := [4]u8{1, 2, 1, 3}
		width  := widths[format]
		header := zstd_read_le(input, width) or_return
		size   := header >> (3 if width == 1 else 4)
		if kind == 0 {
			return zstd_take(input, size)
		}
		value := zstd_read_le(input, 1) or_return
		literals = zstd_literal_buffer(r, int(size)) or_return
		slice.fill(literals, u8(value))
		return literals, nil
	}

	// Compressed and treeless headers split the remaining bits equally between
	// the regenerated size and the compressed size, including the tree if present.
	widths     := [4]u8{3, 3, 4, 5}
	width      := widths[format]
	header     := zstd_read_le(input, width) or_return
	field_bits := width * 4 - 2
	size       := (header >> 4) & ((1 << field_bits) - 1)
	data       := zstd_take(input, header >> (4 + field_bits)) or_return
	table      := &r.frame.huffman
	if kind == 2 {
		zstd_read_tree(table, &data) or_return
	}
	literals = zstd_literal_buffer(r, int(size)) or_return
	zstd_huffman_literals(table, literals, data, format != 0) or_return
	return literals, nil
}

// RFC 8878 gives the predefined distributions for literal length,
// offset and match length. A count of -1 reserves one low-probability state.
@(private, rodata)
ZSTD_LL_COUNTS := [36]i16{
	4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1,
	2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
	-1, -1, -1, -1,
}

@(private, rodata)
ZSTD_OF_COUNTS := [29]i16{
	1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1,
	1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
}

@(private, rodata)
ZSTD_ML_COUNTS := [53]i16{
	1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1,
	1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
	1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1,
	-1, -1, -1, -1, -1,
}

// Length codes below 16 for literals and 32 for matches need no extra bits.
@(private)
ZSTD_Length_Code :: struct {
	base:  u32,
	extra: u8,
}

@(private, rodata)
ZSTD_LL_CODES := [20]ZSTD_Length_Code{
	{16, 1}, {18, 1}, {20, 1}, {22, 1}, {24, 2}, {28, 2}, {32, 3}, {40, 3},
	{48, 4}, {64, 6}, {128, 7}, {256, 8}, {512, 9}, {1024, 10}, {2048, 11},
	{4096, 12}, {8192, 13}, {16384, 14}, {32768, 15}, {65536, 16},
}

@(private, rodata)
ZSTD_ML_CODES := [21]ZSTD_Length_Code{
	{35, 1}, {37, 1}, {39, 1}, {41, 1}, {43, 2}, {47, 2}, {51, 3}, {59, 3},
	{67, 4}, {83, 4}, {99, 5}, {131, 7}, {259, 8}, {515, 9}, {1027, 10},
	{2051, 11}, {4099, 12}, {8195, 13}, {16387, 14}, {32771, 15}, {65539, 16},
}

@(private)
zstd_sequence_count :: proc(input: ^[]u8) -> (count: u32, err: Error) {
	first := zstd_read_le(input, 1) or_return
	if first < 128 {
		return u32(first), nil
	}
	if first == 255 {
		more := zstd_read_le(input, 2) or_return
		return 0x7F00 + u32(more), nil
	}
	more := zstd_read_le(input, 1) or_return
	return u32((first - 128) << 8 | more), nil
}

@(private)
zstd_sequence_table :: proc(
	table:        ^ZSTD_FSE_Table,
	input:        ^[]u8,
	mode:         u64,
	defaults:     []i16,
	symbols:      u32,
	log, max_log: u8,
) -> (err: Error) {
	switch mode {
	case 0: // Predefined
		zstd_build_fse(table, defaults, log)
	case 1: // RLE, a single symbol with no state bits
		symbol := zstd_read_le(input, 1) or_return
		if symbol >= u64(symbols) {
			return ZSTD_Error.Corrupt_Data
		}
		table.entries[0] = {symbol = u8(symbol)}
		table.log        = 0
		table.ready      = true
	case 2: // FSE compressed
		return zstd_read_distribution(table, input, symbols, max_log)
	case 3: // Repeat the last table used in this frame
		if !table.ready {
			return ZSTD_Error.Corrupt_Data
		}
	}
	return nil
}

@(private)
zstd_read_tables :: proc(f: ^ZSTD_Frame, input: ^[]u8) -> (err: Error) {
	modes := zstd_read_le(input, 1) or_return
	if modes & 3 != 0 {
		return ZSTD_Error.Corrupt_Data
	}
	zstd_sequence_table(&f.ll, input, modes >> 6, ZSTD_LL_COUNTS[:], 36, 6, 9) or_return
	zstd_sequence_table(&f.of, input, (modes >> 4) & 3, ZSTD_OF_COUNTS[:], 64, 5, 8) or_return
	return zstd_sequence_table(&f.ml, input, (modes >> 2) & 3, ZSTD_ML_COUNTS[:], 53, 6, 9)
}

@(private)
zstd_read_offset :: proc(r: ^ZSTD_Reverse_Bits, code: u8) -> (value: u64, err: Error) {
	assert(code < 64)
	high := u32(0)
	if code > 32 {
		high = zstd_read_bits(r, code - 32) or_return
	}
	low := zstd_read_bits(r, min(code, 32)) or_return
	return (u64(1) << code) | (u64(high) << 32) | u64(low), nil
}

// Offset values 1 to 3 refer to the last three distances. With no literals the
// indices shift by one, and value 3 means the last distance minus one.
@(private)
zstd_resolve_offset :: proc(offsets: ^[3]u64, value: u64, no_literals: bool) -> u64 {
	assert(value > 0)
	distance: u64
	if value > 3 {
		distance = value - 3
	} else {
		index := value - 1
		if no_literals {
			index += 1
		}
		switch index {
		case 0:
			return offsets[0]
		case 1:
			offsets[0], offsets[1] = offsets[1], offsets[0]
			return offsets[0]
		case 2:
			distance = offsets[2]
		case 3:
			distance = offsets[0] - 1
		}
	}
	offsets^ = {distance, offsets[0], offsets[1]}
	return distance
}

@(private)
zstd_execute_sequence :: proc(f: ^ZSTD_Frame, literals: ^[]u8, ll, ml: u32, value: u64) -> (err: Error) {
	if ll > u32(len(literals^)) {
		return ZSTD_Error.Corrupt_Data
	}
	out := zstd_block_output(f, ll) or_return
	copy(out, literals^[:ll])
	literals^ = literals^[ll:]
	distance := zstd_resolve_offset(&f.offsets, value, ll == 0)
	// Before the first window fills, a match may begin anywhere in the
	// dictionary, even farther away than the declared window size.
	start := 0
	prefix: []u8
	if distance > u64(f.pos) {
		back := distance - u64(f.pos)
		if u64(f.pos) >= f.window_size || back > u64(len(f.dictionary)) {
			return ZSTD_Error.Invalid_Offset
		}
		prefix = f.dictionary[len(f.dictionary) - int(back):]
	} else if distance == 0 || distance > f.window_size {
		return ZSTD_Error.Invalid_Offset
	} else {
		start = f.pos - int(distance)
	}
	match := zstd_block_output(f, ml) or_return
	if len(prefix) != 0 {
		n := copy(match, prefix)
		match = match[n:]
	}
	// A match can repeat its own prefix, so copy forwards even when the ranges overlap.
	for &b, i in match {
		b = f.dst[start + i]
	}
	return nil
}

@(private)
zstd_decode_sequences :: proc(f: ^ZSTD_Frame, literals, data: []u8) -> (err: Error) {
	input, rest := data, literals
	count := zstd_sequence_count(&input) or_return
	if count == 0 {
		if len(input) != 0 {
			return ZSTD_Error.Corrupt_Data
		}
	} else {
		if count > u32(f.block_max / 3) {
			return ZSTD_Error.Corrupt_Data
		}
		zstd_read_tables(f, &input) or_return
		// The three states share a backwards bitstream. The initial states, extra
		// bits and state transitions each occur in a different order.
		r  := zstd_reverse_bits(input) or_return
		ls := zstd_read_bits(&r, f.ll.log) or_return
		os := zstd_read_bits(&r, f.of.log) or_return
		ms := zstd_read_bits(&r, f.ml.log) or_return
		for i in 0..<count {
			l, o, m := f.ll.entries[ls], f.of.entries[os], f.ml.entries[ms]
			offset := zstd_read_offset(&r, o.symbol) or_return
			ml := u32(m.symbol) + 3
			if m.symbol >= 32 {
				code := ZSTD_ML_CODES[m.symbol - 32]
				ml = code.base + (zstd_read_bits(&r, code.extra) or_return)
			}
			ll := u32(l.symbol)
			if l.symbol >= 16 {
				code := ZSTD_LL_CODES[l.symbol - 16]
				ll = code.base + (zstd_read_bits(&r, code.extra) or_return)
			}
			zstd_execute_sequence(f, &rest, ll, ml, offset) or_return
			if i + 1 < count {
				ls = zstd_next_state(&r, l) or_return
				ms = zstd_next_state(&r, m) or_return
				os = zstd_next_state(&r, o) or_return
			}
		}
		if zstd_remaining(&r) != 0 {
			return ZSTD_Error.Corrupt_Data
		}
	}
	out := zstd_block_output(f, u32(len(rest))) or_return
	copy(out, rest)
	return nil
}

@(private)
zstd_block_output :: proc(f: ^ZSTD_Frame, size: u32) -> (out: []u8, err: Error) {
	if int(size) > len(f.dst) - f.pos {
		return nil, General_Error.Output_Too_Short
	}
	start := f.pos
	f.pos += int(size)
	return f.dst[start:f.pos], nil
}
