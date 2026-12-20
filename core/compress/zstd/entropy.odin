package compress_zstd

import "core:math/bits"
import "core:slice"

// FSE table descriptions are read forwards, low bit first. Each field spans at most
// two bytes since the largest table has 512 states.
@(private)
ZSTD_Forward_Bits :: struct {
	data: []u8,
	pos:  u32,
}

@(private)
zstd_forward :: proc(r: ^ZSTD_Forward_Bits, n: u32) -> (value: u32, err: Error) {
	assert(n > 0 && n <= 9)
	if u64(r.pos + n) > u64(len(r.data)) * 8 {
		return 0, ZSTD_Error.Corrupt_Data
	}
	i     := r.pos >> 3
	shift := r.pos & 7
	value = u32(r.data[i])
	if shift + n > 8 {
		value |= u32(r.data[i + 1]) << 8
	}
	r.pos += n
	return (value >> shift) & ((1 << n) - 1), nil
}

// Huffman codes and FSE states are read backwards, starting just below the highest
// set bit in the last byte. The next bit to read is at the high end of word.
@(private)
ZSTD_Reverse_Bits :: struct {
	data:  []u8,
	next:  u32,
	word:  u64,
	count: u8,
}

@(private)
zstd_reverse_bits :: proc(data: []u8) -> (r: ZSTD_Reverse_Bits, err: Error) {
	if len(data) == 0 || data[len(data) - 1] == 0 {
		return {}, ZSTD_Error.Corrupt_Data
	}
	r.data  = data
	r.next  = u32(len(data) - 1)
	last   := data[r.next]
	r.count = bits.log2(last)
	r.word  = (u64(last) << 56) << (8 - r.count)
	return r, nil
}

// The last Huffman lookup may need zero padding. Only the selected code's width
// has to fit in the actual bits left.
@(private)
zstd_peek :: proc(r: ^ZSTD_Reverse_Bits, n: u8) -> u32 {
	assert(n > 0 && n <= 32)
	for r.count < n && r.next > 0 {
		r.next -= 1
		r.word |= u64(r.data[r.next]) << (56 - r.count)
		r.count += 8
	}
	return u32(r.word >> (64 - n))
}

@(private)
zstd_read_bits :: proc(r: ^ZSTD_Reverse_Bits, n: u8) -> (value: u32, err: Error) {
	if n == 0 {
		return 0, nil
	}
	value = zstd_peek(r, n)
	if r.count < n {
		return 0, ZSTD_Error.Corrupt_Data
	}
	r.word <<= n
	r.count -= n
	return value, nil
}

@(private)
zstd_remaining :: proc(r: ^ZSTD_Reverse_Bits) -> u32 {
	return r.next * 8 + u32(r.count)
}

// A Finite State Entropy entry emits a symbol and selects the next state by adding
// the next width bits to base.
@(private)
ZSTD_FSE_Entry :: struct {
	symbol: u8,
	width:  u8,
	base:   u16,
}

@(private)
ZSTD_FSE_Table :: struct {
	entries: [512]ZSTD_FSE_Entry,
	log:     u8,
	ready:   bool,
}

// Normalized counts range from -1 to left. The smaller counts use one bit less
// when that range doesn't fill a power of two.
@(private)
zstd_read_count :: proc(r: ^ZSTD_Forward_Bits, left: u32) -> (count: i16, err: Error) {
	width  := bits.log2(left + 1)
	cutoff := (2 << width) - left - 2
	value  := zstd_forward(r, width) or_return
	if value >= cutoff {
		extra := zstd_forward(r, 1) or_return
		if extra != 0 {
			value += (1 << width) - cutoff
		}
	}
	return i16(value) - 1, nil
}

@(private)
zstd_read_distribution :: proc(table: ^ZSTD_FSE_Table, input: ^[]u8, symbols: u32, max_log: u8) -> (err: Error) {
	counts: [64]i16
	assert(symbols <= len(counts) && max_log <= 9)
	r := ZSTD_Forward_Bits{data = input^}
	log := u8(zstd_forward(&r, 4) or_return) + 5
	if log > max_log {
		return ZSTD_Error.Corrupt_Data
	}
	left := u32(1) << log
	used, nonzero := u32(0), u32(0)
	for left > 0 && used < symbols {
		count := zstd_read_count(&r, left) or_return
		counts[used] = count
		used += 1
		if count != 0 {
			nonzero += 1
			left -= u32(abs(count))
			continue
		}
		// A zero count is followed by a run of further zero counts, two bits at a time.
		for used < symbols {
			repeat := zstd_forward(&r, 2) or_return
			used += repeat
			if repeat != 3 {
				break
			}
		}
	}
	if left != 0 || nonzero < 2 {
		return ZSTD_Error.Corrupt_Data
	}
	input^ = input^[(r.pos + 7) / 8:]
	zstd_build_fse(table, counts[:used], log)
	return nil
}

@(private)
zstd_build_fse :: proc(table: ^ZSTD_FSE_Table, counts: []i16, log: u8) {
	assert(log >= 5 && log <= 9 && len(counts) <= 64)
	size   := u16(1) << log
	high   := size
	next:   [64]u16
	sorted: [512]u8 = ---
	used   := u16(0)
	// Counts of -1 are placed at the end, outside the spread of the other symbols.
	for p, s in counts {
		next[s] = u16(abs(p))
		if p == -1 {
			high -= 1
			table.entries[high].symbol = u8(s)
		} else {
			slice.fill(sorted[used:used + u16(p)], u8(s))
			used += u16(p)
		}
	}
	assert(used == high)
	// The prescribed odd step visits every state once in a power-of-two table.
	step := size / 2 + size / 8 + 3
	index, pos := u16(0), u16(0)
	for _ in 0..<size {
		if pos < high {
			table.entries[pos].symbol = sorted[index]
			index += 1
		}
		pos = (pos + step) & (size - 1)
	}
	assert(index == high && pos == 0)
	for &entry in table.entries[:size] {
		n := next[entry.symbol]
		assert(n > 0 && n < size * 2)
		entry.width = log - u8(bits.log2(n))
		entry.base  = (n << entry.width) - size
		next[entry.symbol] += 1
	}
	table.log   = log
	table.ready = true
}

@(private)
zstd_next_state :: proc(r: ^ZSTD_Reverse_Bits, e: ZSTD_FSE_Entry) -> (state: u32, err: Error) {
	low := zstd_read_bits(r, e.width) or_return
	return u32(e.base) + low, nil
}

@(private)
ZSTD_MAX_DEPTH :: 11

@(private)
ZSTD_Huffman_Code :: struct {
	symbol: u8,
	width:  u8,
}

@(private)
ZSTD_Huffman_Table :: struct {
	codes: [1 << ZSTD_MAX_DEPTH]ZSTD_Huffman_Code,
	depth: u8,
}

// The two interleaved FSE states take turns. Once one runs out of bits for a
// transition, the other still has its last symbol to emit.
@(private)
zstd_compressed_weights :: proc(weights: ^[256]u8, data: []u8) -> (count: u32, err: Error) {
	input := data
	table: ZSTD_FSE_Table
	zstd_read_distribution(&table, &input, ZSTD_MAX_DEPTH + 1, 6) or_return
	r      := zstd_reverse_bits(input) or_return
	first  := zstd_read_bits(&r, table.log) or_return
	second := zstd_read_bits(&r, table.log) or_return
	for i in 0..<254 {
		entry := table.entries[first]
		weights[i] = entry.symbol
		if zstd_remaining(&r) < u32(entry.width) {
			weights[i + 1] = table.entries[second].symbol
			return u32(i + 2), nil
		}
		state := zstd_next_state(&r, entry) or_return
		first, second = second, state
	}
	return 0, ZSTD_Error.Corrupt_Data
}

@(private)
zstd_read_weights :: proc(weights: ^[256]u8, input: ^[]u8) -> (count: u32, err: Error) {
	header := zstd_read_le(input, 1) or_return
	if header < 128 {
		data := zstd_take(input, header) or_return
		return zstd_compressed_weights(weights, data)
	}
	count = u32(header) - 127
	data := zstd_take(input, u64(count + 1) / 2) or_return
	for i in 0..<count {
		weights[i] = (data[i / 2] >> (4 - 4 * (i & 1))) & 15
	}
	return count, nil
}

@(private)
zstd_read_tree :: proc(table: ^ZSTD_Huffman_Table, input: ^[]u8) -> (err: Error) {
	weights: [256]u8
	count := zstd_read_weights(&weights, input) or_return
	total := u32(0)
	rank: [ZSTD_MAX_DEPTH + 1]u32
	for w in weights[:count] {
		if w > ZSTD_MAX_DEPTH {
			return ZSTD_Error.Corrupt_Data
		}
		if w != 0 {
			total += 1 << (w - 1)
			rank[w] += 1
		}
	}
	if total == 0 || total >= len(table.codes) {
		return ZSTD_Error.Corrupt_Data
	}
	// The last weight is implicit. It must fill the remaining slots of the
	// power-of-two lookup table with exactly one symbol.
	depth   := u8(bits.log2(total)) + 1
	missing := (1 << depth) - total
	if missing & (missing - 1) != 0 {
		return ZSTD_Error.Corrupt_Data
	}
	last := u8(bits.log2(missing)) + 1
	weights[count] = last
	rank[last] += 1
	if rank[1] < 2 || rank[1] & 1 != 0 {
		return ZSTD_Error.Corrupt_Data
	}
	// Turn the histogram into the first lookup index of each weight.
	pos := u32(0)
	for w in 1..=depth {
		size := rank[w] << (w - 1)
		rank[w] = pos
		pos += size
	}
	assert(pos == 1 << depth)
	for w, symbol in weights[:count + 1] {
		if w != 0 {
			start := rank[w]
			rank[w] += 1 << (w - 1)
			for &code in table.codes[start:rank[w]] {
				code = {u8(symbol), depth + 1 - w}
			}
		}
	}
	table.depth = depth
	return nil
}

@(private)
zstd_huffman_stream :: proc(table: ^ZSTD_Huffman_Table, dst, src: []u8) -> (err: Error) {
	r := zstd_reverse_bits(src) or_return
	for &b in dst {
		code := table.codes[zstd_peek(&r, table.depth)]
		if code.width > r.count {
			return ZSTD_Error.Corrupt_Data
		}
		b = code.symbol
		r.word <<= code.width
		r.count -= code.width
	}
	if zstd_remaining(&r) != 0 {
		return ZSTD_Error.Corrupt_Data
	}
	return nil
}

@(private)
zstd_huffman_literals :: proc(table: ^ZSTD_Huffman_Table, dst, src: []u8, four: bool) -> (err: Error) {
	if table.depth == 0 {
		return ZSTD_Error.Corrupt_Data
	}
	if !four {
		return zstd_huffman_stream(table, dst, src)
	}
	if len(dst) < 6 || len(src) < 10 {
		return ZSTD_Error.Corrupt_Data
	}
	// The jump table gives three compressed sizes. The fourth stream takes
	// the rest of the input and any rounding falls on its output length.
	jump, data := src[:6], src[6:]
	part := (u32(len(dst)) + 3) / 4
	assert(3 * part <= u32(len(dst)))
	for i in u32(0)..<3 {
		size := zstd_read_le(&jump, 2) or_return
		stream := zstd_take(&data, size) or_return
		zstd_huffman_stream(table, dst[i * part:][:part], stream) or_return
	}
	return zstd_huffman_stream(table, dst[3 * part:], data)
}
