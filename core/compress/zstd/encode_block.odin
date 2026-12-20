package compress_zstd

import "core:math/bits"

@(private)
ZSTD_Sequence :: struct {
	ll, ml, value: u32,
	symbols:       [3]u8, // Literal length, offset, match length
}

@(private)
zstd_length_symbol :: #force_inline proc(length, bias: u32, base: u8, codes: []ZSTD_Length_Code) -> u8 {
	if length < codes[0].base {
		return u8(length - bias)
	}
	i := 1
	for i < len(codes) && codes[i].base <= length {
		i += 1
	}
	return base + u8(i - 1)
}

@(private)
zstd_sequence :: #force_inline proc(ll, ml, value: u32) -> ZSTD_Sequence {
	return {ll, ml, value, {
		zstd_length_symbol(ll, 0, 16, ZSTD_LL_CODES[:]),
		u8(bits.log2(value)),
		zstd_length_symbol(ml, 3, 32, ZSTD_ML_CODES[:]),
	}}
}

@(private)
zstd_write_literals :: proc(s: ^ZSTD, dst, literals: []u8, tree: ^ZSTD_Huffman_Encoder) -> int {
	size := len(literals)
	width := 1 if size < 32 else (2 if size < 4096 else 3)
	header := u64(size) << (3 if width == 1 else 4)
	if width > 1 {
		header |= 4 if width == 2 else 12
	}
	rle := size > 1
	for b in literals {
		if b != literals[0] {
			rle = false
			break
		}
	}
	if rle {
		header |= 1
		size = 1
	}
	if !rle {
		if n := zstd_huffman_section(s, dst, literals, width + size, tree); n != 0 {
			return n
		}
	}
	if width + size > len(dst) {
		return 0
	}
	zstd_store(dst, header, width)
	copy(dst[width:], literals[:size])
	return width + size
}

@(private)
zstd_write_count :: proc(dst: []u8, count: int) -> int {
	if count < 128 {
		dst[0] = u8(count)
		return 1
	}
	if count < 0x7f00 {
		dst[0] = 128 + u8(count >> 8)
		dst[1] = u8(count)
		return 2
	}
	dst[0] = 255
	zstd_store(dst[1:], u64(count - 0x7f00), 2)
	return 3
}

// Symbols are produced by zstd_sequence and index the corresponding
// length and state tables. Verify output space before each section.
@(private)
zstd_write_sequences :: proc(s: ^ZSTD, dst: []u8, sequences: []ZSTD_Sequence) -> int #no_bounds_check {
	if len(dst) < 1 || (len(sequences) != 0 && len(dst) < 7) {
		return 0
	}
	pos := zstd_write_count(dst, len(sequences))
	if len(sequences) == 0 {
		return pos
	}
	modes := &dst[pos]
	modes^ = 0
	pos += 1
	hist: [3][64]int
	for seq in sequences {
		hist[0][seq.symbols[0]] += 1
		hist[1][seq.symbols[1]] += 1
		hist[2][seq.symbols[2]] += 1
	}
	last := sequences[len(sequences) - 1].symbols
	tables: [3]^ZSTD_FSE_Encoder
	candidates: [3]ZSTD_FSE_Encoder
	for &table, i in tables {
		if pos >= len(dst) {
			return 0
		}
		mode: u8
		size: int
		table, mode, size = zstd_select_fse(s, i, dst[pos:], &hist[i], sequences, &candidates[i])
		modes^ |= mode << uint(6 - 2 * i)
		pos += size
	}
	w := ZSTD_Bit_Writer{dst = dst[pos:]}
	states: [3]u32
	for &state, i in states {
		state = zstd_fse_start(tables[i], last[i])
	}
	// Reverse the decoder's LL, ML, OF transitions, then its OF, ML, LL
	// extra bits. The last sequence has no outgoing transitions.
	for i := len(sequences) - 1; i >= 0; i -= 1 {
		seq := sequences[i]
		ll, of, ml := seq.symbols[0], seq.symbols[1], seq.symbols[2]
		if i + 1 < len(sequences) {
			states[1] = zstd_fse_encode(&w, tables[1], of, states[1])
			states[2] = zstd_fse_encode(&w, tables[2], ml, states[2])
			states[0] = zstd_fse_encode(&w, tables[0], ll, states[0])
		}
		// The three transitions take at most 26 bits. Long lengths
		// add up to 32 more, and the offset takes at most 22.
		if ll >= 16 || ml >= 32 {
			zstd_flush_word(&w)
		}
		if ll >= 16 {
			code := ZSTD_LL_CODES[ll - 16]
			zstd_append_bits(&w, seq.ll - code.base, code.extra)
		}
		if ml >= 32 {
			code := ZSTD_ML_CODES[ml - 32]
			zstd_append_bits(&w, seq.ml - code.base, code.extra)
		}
		zstd_append_bits(&w, seq.value, of)
		zstd_flush_word(&w)
		if w.overflow {
			return 0
		}
	}
	for i := 2; i >= 0; i -= 1 {
		zstd_put_bits(&w, states[i], tables[i].log)
	}
	size := zstd_finish_bits(&w)
	if size == 0 {
		return 0
	}
	for table, i in tables {
		s.previous[i] = table^
	}
	s.repeat = true
	return pos + size
}

@(private)
zstd_compressed_block :: proc(s: ^ZSTD, data: []u8, start: int) -> int {
	size := len(data) - start
	if size < 3 {
		return 0
	}
	offsets := s.offsets
	literals, sequences := zstd_parse(s, data, start, &offsets)
	dst := s.block[3:][:size - 1]
	tree: ZSTD_Huffman_Encoder
	n := zstd_write_literals(s, dst, literals, &tree)
	if n == 0 {
		return 0
	}
	m := zstd_write_sequences(s, dst[n:], sequences)
	if m == 0 {
		return 0
	}
	if dst[0] & 3 == 2 {
		s.huffman = tree
	}
	s.offsets = offsets
	return n + m
}
