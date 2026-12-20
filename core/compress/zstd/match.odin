package compress_zstd

import "base:intrinsics"
import "core:math/bits"
import "core:slice"

@(private)
ZSTD_Match :: struct {
	length: int,
	value:  u32, // The encoded offset, including repeat offsets
	score:  int,
}

@(private)
zstd_reset :: proc(s: ^ZSTD) {
	slice.fill(s.head, 0)
	if s.params.strategy == .Double_Fast {
		slice.fill(s.chain, 0)
	}
	s.position = 1 + (1 << s.params.window_log)
	s.offsets = s.dictionary.offsets
	s.repeat = false
	s.huffman = {}
	zstd_predefined(&s.predefined)
	d := &s.dictionary
	if d.id != 0 {
		zstd_invert_fse(&s.previous[0], &d.ll)
		zstd_invert_fse(&s.previous[1], &d.of)
		zstd_invert_fse(&s.previous[2], &d.ml)
		s.repeat = true
		for code, index in d.huffman.codes[:1 << d.huffman.depth] {
			s.huffman.width[code.symbol] = code.width
			s.huffman.code[code.symbol] = u16(index >> (d.huffman.depth - code.width))
		}
	}
	// Index a borrowed suffix. Its last byte immediately precedes the
	// frame, but doesn't contribute to frame size or content checksum.
	dict := d.content
	if len(dict) >= 4 {
		zstd_index(s, dict, len(dict), max(0, len(dict) - (1 << s.params.window_log)), len(dict))
	}
}

// Lowered by tests to exercise normalization on short streams.
@(private)
ZSTD_NORMALIZE_AT :: u32(#config(ZSTD_NORMALIZE_AT, 1 << 30))
#assert(ZSTD_NORMALIZE_AT >= 1 << 24 && ZSTD_NORMALIZE_AT <= 1 << 30)
#assert(ZSTD_NORMALIZE_AT & (ZSTD_NORMALIZE_AT - 1) == 0)

// The heads are absolute positions. Links store distances, so subtracting
// a multiple of every ring size leaves the chains in place.
@(private)
zstd_normalize :: proc(s: ^ZSTD) {
	if s.position < ZSTD_NORMALIZE_AT {
		return
	}
	s.position -= ZSTD_NORMALIZE_AT / 2
	for &v in s.head {
		v = max(v, ZSTD_NORMALIZE_AT / 2) - (ZSTD_NORMALIZE_AT / 2)
	}
	if s.params.strategy == .Double_Fast {
		for &v in s.chain {
			v = max(v, ZSTD_NORMALIZE_AT / 2) - (ZSTD_NORMALIZE_AT / 2)
		}
	}
}

@(private)
zstd_hash :: #force_inline proc "contextless" (word: u32, mask: int) -> int {
	return int((word * 0x9E3779B1) >> 11) & mask
}

@(private)
zstd_hash_long :: #force_inline proc "contextless" (word: u64, mask: int) -> int {
	return int((word * 0xCF1BBCDCB7A56463) >> 44) & mask
}

// Hash positions have four bytes in the block, or eight for the long
// table. Table lengths are powers of two. The three chain strategies
// all index positions in the same way.
@(private)
zstd_index_range :: #force_inline proc(s: ^ZSTD, data: []u8, start, first, end: int, $STRATEGY: ZSTD_Strategy) #no_bounds_check {
	head := s.head
	when STRATEGY != .Fast {
		chain := s.chain
	}
	base := s.position - u32(start)
	for i in first..<min(end, len(data) - 3) {
		pos := base + u32(i)
		h := zstd_hash(u32(intrinsics.unaligned_load((^u32le)(&data[i]))), len(head) - 1)
		when STRATEGY == .Double_Fast {
			if i <= len(data) - 8 {
				word := u64(intrinsics.unaligned_load((^u64le)(&data[i])))
				chain[zstd_hash_long(word, len(chain) - 1)] = pos
			}
		} else when STRATEGY >= .Greedy {
			chain[int(pos) & (len(chain) - 1)] = pos - head[h]
		}
		head[h] = pos
	}
}

@(private)
zstd_index :: proc(s: ^ZSTD, data: []u8, start, first, end: int) {
	switch s.params.strategy {
	case .Fast:
		zstd_index_range(s, data, start, first, end, .Fast)
	case .Double_Fast:
		zstd_index_range(s, data, start, first, end, .Double_Fast)
	case .Greedy, .Lazy, .Lazy2:
		zstd_index_range(s, data, start, first, end, .Greedy)
	}
}

// The candidate starts before the current position, so checking the
// remaining bytes at i also bounds every load at j.
@(private)
zstd_match_length :: #force_inline proc "contextless" (data: []u8, i, j: int) -> int #no_bounds_check {
	n := 0
	for n <= len(data) - i - 8 {
		a := intrinsics.unaligned_load((^u64le)(&data[i + n]))
		b := intrinsics.unaligned_load((^u64le)(&data[j + n]))
		if a != b {
			return n + int(bits.count_trailing_zeros(u64(a ~ b))) / 8
		}
		n += 8
	}
	for i + n < len(data) && data[i + n] == data[j + n] {
		n += 1
	}
	return n
}

@(private)
zstd_dictionary_match :: proc(dict, data: []u8, i, before: int) -> int {
	if before > len(dict) {
		return 0
	}
	n := 0
	for n < min(before, len(data) - i) && dict[len(dict) - before + n] == data[i + n] {
		n += 1
	}
	if n == before {
		n += zstd_match_length(data, i + n, 0)
	}
	return n
}

// The parser only probes positions with at least eight bytes left.
// Compare the entire first word once, including three-byte repeats.
@(private)
zstd_try_match :: #force_inline proc(s: ^ZSTD, best: ^ZSTD_Match, data: []u8, i, distance: int, word: u64, value: u32, $REPEAT: bool, $STRATEGY: ZSTD_Strategy) #no_bounds_check {
	if uint(distance - 1) >= uint(1) << s.params.window_log {
		return
	}
	// At fast levels require one more matching byte for distant
	// offsets to pay for the extra bits of the offset.
	min_length := 3 if REPEAT else (5 if STRATEGY == .Fast && distance > 512 else 4)
	j := i - distance
	length: int
	if j < 0 {
		length = zstd_dictionary_match(s.dictionary.content, data, i, -j)
		if length < min_length {
			return
		}
	} else {
		diff := word ~ u64(intrinsics.unaligned_load((^u64le)(&data[j])))
		if diff << uint(64 - 8 * min_length) != 0 {
			return
		}
		if diff != 0 {
			length = int(bits.count_trailing_zeros(diff)) / 8
		} else {
			length = 8 + zstd_match_length(data, i + 8, j + 8)
		}
	}
	score := length * 8
	when STRATEGY >= .Lazy {
		score -= int(bits.log2(value))
		if s.params.match_cost {
			score -= int(bits.log2(u32(length))) + (0 if REPEAT else 5)
		}
	} else when REPEAT {
		score += 5
	}
	if score > best.score {
		best^ = {length, value, score}
	}
}

// After the first eight bytes without a dictionary all three repeat
// offsets are available in the window. At start they are 1, 4 and 8.
// A new distance always points to data already matched in the frame.
@(private)
zstd_repeats :: #force_inline proc(data: []u8, i: int, word, d1, d2, d3: u64) -> (best: ZSTD_Match) #no_bounds_check {
	diffs := [3]u64{
		word ~ u64(intrinsics.unaligned_load((^u64le)(&data[i - int(d1)]))),
		word ~ u64(intrinsics.unaligned_load((^u64le)(&data[i - int(d2)]))),
		word ~ u64(intrinsics.unaligned_load((^u64le)(&data[i - int(d3)]))),
	}
	// A repeat offset of one minus one is invalid.
	if d3 == 0 {
		diffs[2] = 1
	}
	distances := [3]u64{d1, d2, d3}
	#unroll for k in 0..<3 {
		diff := diffs[k]
		if diff & 0xffffff == 0 {
			n: int
			if diff != 0 {
				n = int(bits.count_trailing_zeros(diff)) / 8
			} else {
				n = 8 + zstd_match_length(data, i + 8, i - int(distances[k]) + 8)
			}
			if n > best.length {
				best = {n, u32(k) + 1, n * 8 + 5}
			}
		}
	}
	return
}

@(private)
zstd_find_match :: #force_inline proc(s: ^ZSTD, data: []u8, start, i: int, offsets: ^[3]u64, no_literals: bool, $STRATEGY: ZSTD_Strategy, $INSERT: bool) -> (best: ZSTD_Match) #no_bounds_check {
	word := u64(intrinsics.unaligned_load((^u64le)(&data[i])))
	pos := s.position + u32(i - start)
	h := zstd_hash(u32(word), len(s.head) - 1)
	prev := s.head[h]
	when INSERT {
		s.head[h] = pos
		when STRATEGY >= .Greedy {
			s.chain[int(pos) & (len(s.chain) - 1)] = pos - prev
		}
	}
	when STRATEGY == .Double_Fast {
		long := zstd_hash_long(word, len(s.chain) - 1)
		long_distance := pos - s.chain[long]
		when INSERT {
			s.chain[long] = pos
		}
		zstd_try_match(s, &best, data, i, int(long_distance), word, long_distance + 3, false, STRATEGY)
	}
	d1 := offsets[1] if no_literals else offsets[0]
	d2 := offsets[2] if no_literals else offsets[1]
	d3 := offsets[0] - 1 if no_literals else offsets[2]
	if STRATEGY <= .Double_Fast && i >= 8 && len(s.dictionary.content) == 0 {
		repeat := zstd_repeats(data, i, word, d1, d2, d3)
		if repeat.score > best.score {
			best = repeat
		}
	} else {
		zstd_try_match(s, &best, data, i, int(d1), word, 1, true, STRATEGY)
		zstd_try_match(s, &best, data, i, int(d2), word, 2, true, STRATEGY)
		zstd_try_match(s, &best, data, i, int(d3), word, 3, true, STRATEGY)
	}

	when STRATEGY <= .Double_Fast {
		d := pos - prev
		zstd_try_match(s, &best, data, i, int(d), word, d + 3, false, STRATEGY)
	} else {
		if best.length >= min(128, len(data) - i) {
			return
		}
		// Reserve the full chain search for the current position.
		// Lookahead probes compete with a match already found.
		depth := s.params.depth if INSERT else s.params.depth / 2
		for _ in 0..<depth {
			d := pos - prev
			if d > 1 << s.params.window_log {
				break
			}
			zstd_try_match(s, &best, data, i, int(d), word, d + 3, false, STRATEGY)
			if int(d) >= len(s.chain) || best.length >= min(256, len(data) - i) {
				break
			}
			prev -= s.chain[int(prev) & (len(s.chain) - 1)]
		}
	}
	return
}

@(private)
zstd_parse :: proc(s: ^ZSTD, data: []u8, start: int, offsets: ^[3]u64) -> (literals: []u8, sequences: []ZSTD_Sequence) {
	switch s.params.strategy {
	case .Fast:        return zstd_parse_matches(s, data, start, offsets, .Fast)
	case .Double_Fast: return zstd_parse_matches(s, data, start, offsets, .Double_Fast)
	case .Greedy:      return zstd_parse_matches(s, data, start, offsets, .Greedy)
	case .Lazy:        return zstd_parse_matches(s, data, start, offsets, .Lazy)
	case .Lazy2:       return zstd_parse_matches(s, data, start, offsets, .Lazy2)
	}
	unreachable()
}

// Each sequence consumes at least three input bytes. The sequence
// buffer has one slot per three bytes and the literals fit in one block.
@(private)
zstd_parse_matches :: proc(s: ^ZSTD, data: []u8, start: int, offsets: ^[3]u64, $STRATEGY: ZSTD_Strategy) -> (literals: []u8, sequences: []ZSTD_Sequence) #no_bounds_check {
	anchor, i := start, start
	lit, count := 0, 0
	for i <= len(data) - 8 {
		best := zstd_find_match(s, data, start, i, offsets, anchor == i, STRATEGY, true)
		if best.length == 0 {
			// Probe progressively less often in incompressible stretches.
			i += 1 + min(64, (i - anchor) >> s.params.skip_log)
			continue
		}
		first := i
		when STRATEGY >= .Lazy {
			lookahead := 2 if STRATEGY == .Lazy2 else 1
			if best.length < 32 {
				for j in i + 1..=min(i + lookahead, len(data) - 8) {
					next := zstd_find_match(s, data, start, j, offsets, false, STRATEGY, false)
					if next.score > best.score + (j - i) * 3 {
						best = next
						i = j
					}
				}
			}
		}
		// There are at least eight bytes left on both sides at each
		// probe. A short literal run can be copied with one word.
		if i - anchor <= 8 {
			word := intrinsics.unaligned_load((^u64)(&data[anchor]))
			intrinsics.unaligned_store((^u64)(&s.literals[lit]), word)
		} else {
			copy(s.literals[lit:], data[anchor:i])
		}
		lit += i - anchor
		s.sequences[count] = zstd_sequence(u32(i - anchor), u32(best.length), best.value)
		count += 1
		zstd_resolve_offset(offsets, u64(best.value), i == anchor)
		i += best.length
		anchor = i
		// The lookup inserted the first position. Index the ends of
		// fast matches with a fixed number of hashes.
		when STRATEGY <= .Double_Fast {
			if i <= len(data) - 7 {
				zstd_index_range(s, data, start, first + 1, first + 2, STRATEGY)
				zstd_index_range(s, data, start, i - 2, i, STRATEGY)
			}
		} else {
			zstd_index_range(s, data, start, first + 1, i, STRATEGY)
		}
	}
	if count == 0 {
		return data[start:], nil
	}
	lit += copy(s.literals[lit:], data[anchor:])
	return s.literals[:lit], s.sequences[:count]
}
