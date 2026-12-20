package compress_zstd

import "base:intrinsics"
import "core:math/bits"

// Emit low bits first. A candidate that would overflow the block is
// discarded without changing the frame's offsets or entropy tables.
@(private)
ZSTD_Bit_Writer :: struct {
	dst:      []u8,
	pos:      int,
	word:     u64,
	count:    u8,
	overflow: bool,
}

@(private)
zstd_put_bits :: #force_inline proc(w: ^ZSTD_Bit_Writer, value: u32, width: u8) {
	if w.overflow {
		return
	}
	w.word |= u64(value & ((1 << width) - 1)) << w.count
	w.count += width
	for w.count >= 8 {
		if w.pos >= len(w.dst) {
			w.overflow = true
			return
		}
		w.dst[w.pos] = u8(w.word)
		w.pos += 1
		w.word >>= 8
		w.count -= 8
	}
}

// The sequence and literal loops batch up to 57 bits between flushes.
// Write whole words where there is room and keep the partial byte.
// An individual field has at most 22 bits.
@(private)
zstd_append_bits :: #force_inline proc(w: ^ZSTD_Bit_Writer, value: u32, width: u8) {
	w.word |= u64(value & ((1 << (width & 31)) - 1)) << (w.count & 63)
	w.count += width
}

@(private)
zstd_flush_word :: #force_inline proc(w: ^ZSTD_Bit_Writer) {
	if len(w.dst) - w.pos >= 8 {
		intrinsics.unaligned_store((^u64le)(&w.dst[w.pos]), u64le(w.word))
		w.pos += int(w.count >> 3)
		w.word >>= w.count & 56
		w.count &= 7
	} else {
		zstd_put_bits(w, 0, 0)
	}
}

@(private)
zstd_finish_bits :: proc(w: ^ZSTD_Bit_Writer) -> int {
	zstd_put_bits(w, 1, 1)
	if w.count > 0 {
		zstd_put_bits(w, 0, 8 - w.count)
	}
	return 0 if w.overflow else w.pos
}

// Each symbol owns a contiguous list of predecessor states, in decoder
// table order. An entry numbered n in [frequency, 2*frequency) produces
// the next state by shifting n left and reading the low bits.
@(private)
ZSTD_FSE_Encoder :: struct {
	states: [512]u16,
	first:  [64]u16,
	freq:   [64]u16,
	delta:  [64]u32,
	log:    u8,
}

@(private)
zstd_invert_fse :: proc(enc: ^ZSTD_FSE_Encoder, table: ^ZSTD_FSE_Table) {
	enc.log = table.log
	enc.freq = {}
	entries := table.entries[:1 << table.log]
	for entry in entries {
		enc.freq[entry.symbol] += 1
	}
	pos := u16(0)
	for n, i in enc.freq {
		enc.first[i] = pos
		if n != 0 {
			// For a target below n << width the transition emits
			// one fewer bit. Fold this threshold into a fixed-point
			// bit count so encoding needs one add and a shift.
			width := u32(table.log) - u32(bits.log2(n))
			enc.delta[i] = (width << 16) + (1 << table.log) - (u32(n) << width)
		}
		pos += n
	}
	next := enc.first
	for entry, state in entries {
		enc.states[next[entry.symbol]] = u16(state)
		next[entry.symbol] += 1
	}
}

@(private)
zstd_predefined :: proc(tables: ^[3]ZSTD_FSE_Encoder) {
	table: ZSTD_FSE_Table
	for counts, i in ([][]i16{ZSTD_LL_COUNTS[:], ZSTD_OF_COUNTS[:], ZSTD_ML_COUNTS[:]}) {
		zstd_build_fse(&table, counts, 5 if i == 1 else 6)
		zstd_invert_fse(&tables[i], &table)
	}
}

@(private)
zstd_fse_start :: proc(table: ^ZSTD_FSE_Encoder, symbol: u8) -> u32 {
	return u32(table.states[table.first[symbol]])
}

// Symbol indices come from the encoder. Inverting the decoding table
// places every predecessor in its symbol's range of at most 512 states.
@(private)
zstd_fse_step :: #force_inline proc(table: ^ZSTD_FSE_Encoder, symbol: u8, state: u32) -> (u32, u8) #no_bounds_check {
	width := u8((state + table.delta[symbol]) >> 16)
	target := state + (1 << table.log)
	index := table.first[symbol] + u16(target >> width) - table.freq[symbol]
	return u32(table.states[index]), width
}

@(private)
zstd_fse_encode :: #force_inline proc(w: ^ZSTD_Bit_Writer, table: ^ZSTD_FSE_Encoder, symbol: u8, state: u32) -> u32 {
	next, width := zstd_fse_step(table, symbol, state)
	zstd_append_bits(w, state, width)
	return next
}

// Scale to a power of two, retaining at least one state per symbol. The
// remainders are signed so over-represented symbols lose states first.
@(private)
zstd_normalize_counts :: proc(hist: []int, total: int, max_log: u8, counts: []i16) -> u8 {
	used := 0
	for n in hist {
		if n > 0 {
			used += 1
		}
	}
	log := clamp(u8(bits.log2(u32(max(total / 4, used * 2)))), 5, max_log)
	size := 1 << log
	left := size
	remainders: [64]int
	for n, i in hist {
		if n > 0 {
			p := max(1, n * size / total)
			counts[i] = i16(p)
			remainders[i] = n * size - p * total
			left -= p
		}
	}
	for left != 0 {
		best := -1
		for n, i in counts {
			if n == 0 || (left < 0 && n == 1) {
				continue
			}
			if best < 0 || (left > 0 && remainders[i] > remainders[best]) ||
			   (left < 0 && remainders[i] < remainders[best]) {
				best = i
			}
		}
		step := 1 if left > 0 else -1
		counts[best] += i16(step)
		remainders[best] -= step * total
		left -= step
	}
	for &p, i in counts {
		if p == 1 && hist[i] * size < total {
			p = -1
		}
	}
	return log
}

@(private)
zstd_write_distribution :: proc(dst: []u8, counts: []i16, log: u8) -> int {
	w := ZSTD_Bit_Writer{dst = dst}
	zstd_put_bits(&w, u32(log - 5), 4)
	left := u32(1) << log
	i := 0
	for left != 0 {
		n := counts[i]
		i += 1
		width  := u8(bits.log2(left + 1))
		cutoff := (2 << width) - left - 2
		value  := u32(n + 1)
		if value >= 1 << width {
			value += cutoff
		}
		zstd_put_bits(&w, value, width + u8(value >= cutoff))
		left -= u32(abs(n))
		if n == 0 {
			first := i
			for counts[i] == 0 {
				i += 1
			}
			run := i - first
			for run >= 3 {
				zstd_put_bits(&w, 3, 2)
				run -= 3
			}
			zstd_put_bits(&w, u32(run), 2)
		}
	}
	if w.count != 0 {
		zstd_put_bits(&w, 0, 8 - w.count)
	}
	return 0 if w.overflow else w.pos
}

@(private)
zstd_make_fse :: proc(enc: ^ZSTD_FSE_Encoder, dst: []u8, hist: []int, total: int, max_log: u8) -> int {
	counts: [64]i16
	log := zstd_normalize_counts(hist, total, max_log, counts[:len(hist)])
	table: ZSTD_FSE_Table
	zstd_build_fse(&table, counts[:len(hist)], log)
	zstd_invert_fse(enc, &table)
	return zstd_write_distribution(dst, counts[:len(hist)], log)
}

// Estimate the cost of a distribution from the histogram, in bits. The
// last symbol selects the initial state. Other occurrences cost roughly
// log2(table size / frequency) bits. Interpolate between powers of two
// with eight fractional bits to avoid rescanning the sequences per table.
@(private)
zstd_fse_cost :: proc(t: ^ZSTD_FSE_Encoder, hist: ^[64]int, sequences: []ZSTD_Sequence, index: int) -> int {
	last := sequences[len(sequences) - 1].symbols[index]
	// For short streams a single bit can decide whether a dictionary
	// table wins. Count transitions directly while that's cheaper.
	if len(sequences) <= 32 {
		if t.freq[last] == 0 {
			return max(int)
		}
		state := zstd_fse_start(t, last)
		cost := int(t.log)
		for i := len(sequences) - 2; i >= 0; i -= 1 {
			symbol := sequences[i].symbols[index]
			if t.freq[symbol] == 0 {
				return max(int)
			}
			width: u8
			state, width = zstd_fse_step(t, symbol, state)
			cost += int(width)
		}
		return cost
	}
	cost := int(t.log) << 8
	for count, i in hist {
		if count == 0 {
			continue
		}
		freq := int(t.freq[i])
		if freq == 0 {
			return max(int)
		}
		width := t.log - u8(bits.log2(u32(freq)))
		fraction := (freq << width) - (1 << t.log)
		x := (fraction << 8) >> t.log
		cost += (count - int(i == int(last))) * ((int(width) << 8) - x - ((x * (256 - x)) >> 10))
	}
	return (cost + 128) >> 8
}

@(private)
zstd_select_fse :: proc(s: ^ZSTD, index: int, dst: []u8, hist: ^[64]int, sequences: []ZSTD_Sequence, candidate: ^ZSTD_FSE_Encoder) -> (table: ^ZSTD_FSE_Encoder, mode: u8, size: int) {
	total := len(sequences)
	last := sequences[total - 1].symbols[index]
	table = &s.predefined[index]
	best := zstd_fse_cost(table, hist, sequences, index)
	if s.repeat {
		cost := zstd_fse_cost(&s.previous[index], hist, sequences, index)
		if cost <= best {
			table, mode, best = &s.previous[index], 3, cost
		}
	}
	if best <= 8 {
		return
	}
	if hist[last] == total {
		candidate.freq[last] = 1
		dst[0] = last
		return candidate, 1, 1
	}
	if best > 24 {
		n := zstd_make_fse(candidate, dst, hist[:], total, 8 if index == 1 else 9)
		if n > 0 && 8 * n + zstd_fse_cost(candidate, hist, sequences, index) < best {
			return candidate, 2, n
		}
	}
	return
}
